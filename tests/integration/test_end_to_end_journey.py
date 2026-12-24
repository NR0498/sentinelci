"""Full end-to-end control-plane, worker, approval, waiver, and artifact journey (OBJ-030)."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from app.api.v1.artifacts import set_storage_service
from app.db.session import init_db, reset_db_engine
from app.main import app
from app.services.storage_service import StorageService
from worker.agent import WorkerAgent
from worker.client import ControlPlaneClient
from worker.sandbox.driver import SubprocessSandboxDriver


class _InMemoryS3Storage(StorageService):
    """Deterministic in-memory S3 + SNS fake for offline integration testing."""

    def __init__(self) -> None:
        self._objects: dict[str, bytes] = {}
        super().__init__()
        self._s3 = MagicMock()
        self._sns = MagicMock()
        self._sqs = MagicMock()
        self._clients["s3"] = self._s3
        self._clients["sns"] = self._sns
        self._clients["sqs"] = self._sqs

        def _put_object(**kwargs: Any) -> dict[str, Any]:
            body = kwargs["Body"]
            data = body.read() if hasattr(body, "read") else bytes(body)
            self._objects[kwargs["Key"]] = data
            return {"ETag": '"test-etag"'}

        def _get_object(**kwargs: Any) -> dict[str, Any]:
            raw = self._objects[kwargs["Key"]]
            stream = MagicMock()
            stream.read.return_value = raw
            return {"Body": stream}

        self._s3.put_object.side_effect = _put_object
        self._s3.get_object.side_effect = _get_object
        self._s3.generate_presigned_url.side_effect = (
            lambda _op, Params, ExpiresIn: (
                f"https://s3.local/{Params['Bucket']}/{Params['Key']}?exp={ExpiresIn}"
            )
        )
        self._sns.publish.return_value = {"MessageId": "msg-test-001"}


class _TestClientRequestsAdapter:
    """Routes ControlPlaneClient HTTP POST calls directly into FastAPI TestClient."""

    def __init__(self, client: TestClient) -> None:
        self._client = client

    def post(self, url: str, **kwargs: Any) -> Any:
        path = "/" + url.split("://", 1)[1].split("/", 1)[1]
        return self._client.post(
            path,
            headers=kwargs.get("headers"),
            json=kwargs.get("json"),
        )


def test_complete_devsecops_lifecycle_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "e2e-journey.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("SENTINELCI_WORKER_TOKEN", "e2e-worker-secret")
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "e2e-gh-webhook-secret")
    monkeypatch.setenv("SENTINELCI_ALLOW_UNTRUSTED_SUBPROCESS", "true")

    reset_db_engine(f"sqlite:///{db_file}")
    init_db()
    storage = _InMemoryS3Storage()
    set_storage_service(storage)

    with TestClient(app) as client:
        # 1. Register Owner + Developer users
        owner_reg = client.post(
            "/api/v1/auth/register",
            json={"email": "owner@acme.dev", "display_name": "Org Owner"},
        )
        assert owner_reg.status_code == 201
        owner_hdrs = {"Authorization": f"Bearer {owner_reg.json()['access_token']}"}

        dev_reg = client.post(
            "/api/v1/auth/register",
            json={"email": "dev@acme.dev", "display_name": "App Developer"},
        )
        assert dev_reg.status_code == 201
        dev_id = dev_reg.json()["user"]["id"]
        dev_hdrs = {"Authorization": f"Bearer {dev_reg.json()['access_token']}"}

        # 2. Create Organization, add developer member, create Project
        org = client.post(
            "/api/v1/organizations",
            headers=owner_hdrs,
            json={"name": "Acme Corp", "slug": "acme-e2e"},
        )
        assert org.status_code == 201
        org_id = org.json()["id"]

        add_dev = client.post(
            f"/api/v1/organizations/{org_id}/members",
            headers=owner_hdrs,
            json={"user_id": dev_id, "role": "developer"},
        )
        assert add_dev.status_code == 201

        proj = client.post(
            "/api/v1/projects",
            headers=owner_hdrs,
            json={
                "organization_id": org_id,
                "name": "Payments Service",
                "slug": "payments-svc",
                "repository_full_name": "acme-corp/payments-svc",
                "default_branch": "main",
            },
        )
        assert proj.status_code == 201
        project_id = proj.json()["id"]

        # 3. Configure production environment (approval required) & write-only secret
        env_resp = client.post(
            f"/api/v1/projects/{project_id}/environments",
            headers=owner_hdrs,
            json={
                "name": "production",
                "branch_pattern": "main",
                "requires_approval": True,
            },
        )
        assert env_resp.status_code == 201

        secret_value = "prod-deploy-super-secret-xyz987"
        sec_resp = client.post(
            f"/api/v1/projects/{project_id}/secrets",
            headers=owner_hdrs,
            json={"name": "DEPLOY_TOKEN", "value": secret_value},
        )
        assert sec_resp.status_code == 201
        assert secret_value not in sec_resp.text

        # 4. Save versioned .sentinelci.yml with build -> deploy(production) DAG
        pipeline_yaml = """
version: 1
jobs:
  build:
    name: Build and Print Masked Secret
    image: python:3.11-slim
    steps:
      - name: Echo Test
        run: "PY:import os; print(os.environ.get('DEPLOY_TOKEN', 'none'))"
  deploy:
    name: Deploy Production
    image: python:3.11-slim
    needs: [build]
    environment: production
    steps:
      - name: Release
        run: "PY:print('deployed ok')"
"""
        cfg_resp = client.post(
            f"/api/v1/projects/{project_id}/pipeline-configs",
            headers=owner_hdrs,
            json={"raw_yaml": pipeline_yaml},
        )
        assert cfg_resp.status_code == 201

        # 5. Trigger via signed GitHub push webhook & confirm replay deduplication
        gh_payload = json.dumps(
            {
                "ref": "refs/heads/main",
                "after": "abcdef1234567890",
                "repository": {"full_name": "acme-corp/payments-svc"},
                "pusher": {"name": "dev@acme.dev"},
            }
        ).encode("utf-8")
        sig = "sha256=" + hmac.new(
            b"e2e-gh-webhook-secret", gh_payload, hashlib.sha256
        ).hexdigest()
        wh_headers = {
            "Content-Type": "application/json",
            "X-GitHub-Event": "push",
            "X-GitHub-Delivery": "delivery-e2e-001",
            "X-Hub-Signature-256": sig,
        }
        wh1 = client.post("/api/v1/webhooks/github", content=gh_payload, headers=wh_headers)
        assert wh1.status_code == 202
        triggered = wh1.json()["runs_triggered"]
        assert len(triggered) == 1
        run_id = triggered[0]

        wh2 = client.post("/api/v1/webhooks/github", content=gh_payload, headers=wh_headers)
        assert wh2.status_code == 200
        assert wh2.json()["status"] == "duplicate"

        # 6. Pull-only worker executes build job and scrubs secret from logs
        cp_client = ControlPlaneClient(
            base_url="http://testserver",
            worker_token="e2e-worker-secret",
            session=_TestClientRequestsAdapter(client),  # type: ignore[arg-type]
        )
        worker = WorkerAgent(
            client=cp_client,
            sandbox=SubprocessSandboxDriver(),
            worker_id="e2e-worker-1",
            heartbeat_interval_seconds=5.0,
        )
        claimed_build = cp_client.claim_job(worker_id="e2e-worker-1")
        assert claimed_build is not None
        assert claimed_build["job_key"] == "build"
        assert worker.execute_job(claimed_build, secrets={"DEPLOY_TOKEN": secret_value}) == "passed"

        # Verify secret scrubbed in step logs & archived to S3
        jobs_mid = client.get(f"/api/v1/runs/{run_id}/jobs", headers=owner_hdrs).json()
        by_key = {j["job_key"]: j for j in jobs_mid}
        assert by_key["build"]["status"] == "passed"
        assert by_key["deploy"]["status"] == "awaiting_approval"

        build_step_id = by_key["build"]["steps"][0]["id"]
        step_log = client.get(
            f"/api/v1/runs/{run_id}/steps/{build_step_id}/logs", headers=owner_hdrs
        )
        assert step_log.status_code == 200
        assert "[REDACTED]" in step_log.json()["content"]
        assert secret_value not in step_log.json()["content"]

        # 7. Developer cannot approve production deploy (403); owner approves (200)
        dev_approve = client.post(
            f"/api/v1/runs/{run_id}/approve",
            headers=dev_hdrs,
            json={"approver": "dev@acme.dev", "approver_role": "admin"},
        )
        assert dev_approve.status_code == 403

        owner_approve = client.post(
            f"/api/v1/runs/{run_id}/approve",
            headers=owner_hdrs,
            json={"approver": "owner@acme.dev", "approver_role": "owner"},
        )
        assert owner_approve.status_code == 200
        assert worker.run_once() == "passed"

        final_run = client.get(f"/api/v1/runs/{run_id}", headers=owner_hdrs).json()
        assert final_run["status"] == "passed"

        # 8. Submit vuln -> blocked -> time-bound waiver -> re-run passes -> revoke
        finding_payload = {
            "advisory_id": "CVE-2026-10001",
            "scanner": "Trivy",
            "category": "sca",
            "severity": "high",
            "package_name": "cryptography",
            "installed_version": "41.0.0",
            "fixed_version": "46.0.7",
            "fix_available": True,
            "title": "Sample High Advisory",
        }
        blocked_run = client.post(
            f"/api/v1/projects/{project_id}/runs",
            headers=dev_hdrs,
            json={
                "branch": "main",
                "commit_sha": "1111111",
                "tests_status": "passed",
                "lint_status": "passed",
                "coverage_percent": 91.5,
                "evidence_complete": True,
                "findings": [finding_payload],
            },
        )
        assert blocked_run.status_code == 201
        assert blocked_run.json()["gate_passed"] is False

        findings_list = client.get(
            f"/api/v1/projects/{project_id}/findings?severity=high",
            headers=owner_hdrs,
        ).json()["items"]
        assert len(findings_list) == 1
        finding_id = findings_list[0]["id"]

        waiver = client.post(
            f"/api/v1/findings/{finding_id}/waivers",
            headers=owner_hdrs,
            json={
                "approved_by": "owner@acme.dev",
                "reason": "Mitigated by WAF rule while upgrading package",
                "expires_at": (datetime.now(timezone.utc) + timedelta(days=7)).isoformat(),
            },
        )
        assert waiver.status_code == 201
        waiver_id = waiver.json()["id"]

        # Re-run with identical finding now passes gate
        waived_run = client.post(
            f"/api/v1/projects/{project_id}/runs",
            headers=dev_hdrs,
            json={
                "branch": "main",
                "commit_sha": "2222222",
                "tests_status": "passed",
                "lint_status": "passed",
                "coverage_percent": 92.0,
                "evidence_complete": True,
                "findings": [finding_payload],
            },
        )
        assert waived_run.status_code == 201
        assert waived_run.json()["gate_passed"] is True

        # Revoke waiver -> finding returns to open
        revoked = client.post(f"/api/v1/waivers/{waiver_id}/revoke", headers=owner_hdrs)
        assert revoked.status_code == 200
        assert revoked.json()["revoked_at"] is not None

        # 9. Upload artifact -> SHA-256 indexed + presigned download URL issued
        upload = client.post(
            f"/api/v1/projects/{project_id}/artifacts/upload",
            headers=dev_hdrs,
            files={"file": ("trivy-clean.json", b'{"Results": []}', "application/json")},
        )
        assert upload.status_code == 200
        listed = client.get(
            f"/api/v1/projects/{project_id}/artifacts", headers=owner_hdrs
        ).json()
        assert listed["total"] == 1
        art_id = listed["items"][0]["id"]
        dl = client.get(f"/api/v1/artifacts/{art_id}/download-url", headers=owner_hdrs)
        assert dl.status_code == 200
        assert dl.json()["download_url"].startswith("https://s3.local/")

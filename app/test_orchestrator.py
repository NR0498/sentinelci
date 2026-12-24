import json
from datetime import timedelta
from io import BytesIO
from pathlib import Path
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.api.v1.logs import get_log_service
from app.db.base import utc_now
from app.db.models import AuditLog, PipelineJob
from app.db.session import SessionLocal, init_db, reset_db_engine
from app.main import app, aws_service
from app.services.log_service import StepLogService, TRUNCATION_NOTICE
from sentinelci_core.pipeline_spec import (
    PipelineSpecError,
    export_pipeline_json_schema,
    parse_pipeline_yaml,
)

REPO_ROOT = Path(__file__).resolve().parent.parent

DIAMOND_YAML = """
version: 1
name: Diamond Pipeline
triggers:
  push:
    branches: [main]
security:
  fail_closed: true
  mandatory_scanners: [trivy, pip-audit]
jobs:
  build:
    name: Build App
    image: python:3.11-slim
    retries: 1
    steps:
      - name: Install deps
        run: pip install -r requirements/base.txt
  lint:
    name: Lint Code
    needs: [build]
    steps:
      - name: Run flake8
        run: flake8 app
  test:
    name: Run Tests
    needs: [build]
    steps:
      - name: Run pytest
        run: pytest app
  package:
    name: Package Release
    needs: [lint, test]
    steps:
      - name: Build image
        run: echo packaging
"""

DEPLOY_GATED_YAML = """
version: 1
name: Gated Deploy Pipeline
security:
  fail_closed: true
  mandatory_scanners: [trivy, pip-audit]
jobs:
  build:
    name: Build
    steps:
      - name: Build
        run: echo build
  deploy_prod:
    name: Deploy Production
    needs: [build]
    environment: production
    steps:
      - name: Deploy
        run: echo deploy
"""


class _FakeMemoryS3:
    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}

    def put_object(self, Bucket, Key, Body, **_kwargs):
        self.objects[f"{Bucket}/{Key}"] = Body if isinstance(Body, bytes) else Body.read()
        return {"ETag": "fake"}

    def get_object(self, Bucket, Key):
        data = self.objects[f"{Bucket}/{Key}"]
        return {"Body": BytesIO(data)}


@pytest.fixture()
def orch_client(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "test_orchestrator.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    monkeypatch.setenv("DATABASE_URL", db_url)
    reset_db_engine(db_url)
    init_db()

    fake_s3 = _FakeMemoryS3()
    monkeypatch.setattr(aws_service, "_clients", {"s3": fake_s3})

    with TestClient(app) as client:
        reg = client.post(
            "/api/v1/auth/register",
            json={"email": "orch@acme.test", "display_name": "Orch Owner"},
        )
        assert reg.status_code == 201
        client.headers["Authorization"] = f"Bearer {reg.json()['access_token']}"
        client.headers["X-Worker-Token"] = "sentinelci-local-worker-token"
        yield client, fake_s3

    reset_db_engine("sqlite:///:memory:")


def _create_org_and_project(client: TestClient, slug_suffix: str = "a") -> tuple[str, str]:
    org = client.post(
        "/api/v1/organizations",
        json={"name": f"Org {slug_suffix}", "slug": f"org-{slug_suffix}"},
    ).json()
    proj = client.post(
        "/api/v1/projects",
        json={
            "organization_id": org["id"],
            "name": f"Proj {slug_suffix}",
            "slug": f"proj-{slug_suffix}",
            "repository_full_name": f"org-{slug_suffix}/proj-{slug_suffix}",
        },
    ).json()
    return org["id"], proj["id"]


def test_pipeline_spec_validates_diamond_dag_and_rejects_violations():
    spec = parse_pipeline_yaml(DIAMOND_YAML)
    assert spec.topological_layers() == [["build"], ["lint", "test"], ["package"]]
    assert export_pipeline_json_schema()["title"] == "PipelineSpec"
    assert json.loads(
        (REPO_ROOT / "schemas" / "pipeline-v1.schema.json").read_text(encoding="utf-8")
    )["properties"]["version"]["const"] == 1

    # Cyclic dependency rejected.
    cyclic = """
version: 1
jobs:
  a:
    name: A
    needs: [b]
    steps: [{name: s, run: echo a}]
  b:
    name: B
    needs: [a]
    steps: [{name: s, run: echo b}]
"""
    with pytest.raises(PipelineSpecError, match="Cyclic"):
        parse_pipeline_yaml(cyclic)

    # Disabling fail-closed rejected.
    disable_gate = """
version: 1
security:
  fail_closed: false
jobs:
  a:
    name: A
    steps: [{name: s, run: echo a}]
"""
    with pytest.raises(PipelineSpecError, match="fail_closed"):
        parse_pipeline_yaml(disable_gate)

    # Disabling org-mandated scanners rejected.
    missing_scanner = """
version: 1
security:
  mandatory_scanners: [trivy]
jobs:
  a:
    name: A
    steps: [{name: s, run: echo a}]
"""
    with pytest.raises(PipelineSpecError, match="pip-audit"):
        parse_pipeline_yaml(missing_scanner)

    # Privileged container & Docker socket mount rejected.
    priv_yaml = """
version: 1
jobs:
  a:
    name: A
    privileged: true
    steps: [{name: s, run: echo a}]
"""
    with pytest.raises(PipelineSpecError, match="privileged"):
        parse_pipeline_yaml(priv_yaml)

    sock_yaml = """
version: 1
jobs:
  a:
    name: A
    mount_docker_socket: true
    steps: [{name: s, run: echo a}]
"""
    with pytest.raises(PipelineSpecError, match="docker.sock"):
        parse_pipeline_yaml(sock_yaml)

    # Unknown top-level key rejected (extra=forbid).
    unknown_key = """
version: 1
mystery_field: true
jobs:
  a:
    name: A
    steps: [{name: s, run: echo a}]
"""
    with pytest.raises(PipelineSpecError):
        parse_pipeline_yaml(unknown_key)


def test_diamond_dag_execution_parallelism_idempotency_and_concurrency(orch_client):
    client, _ = orch_client
    _, project_id = _create_org_and_project(client, "dag")

    cfg = client.post(
        f"/api/v1/projects/{project_id}/pipeline-configs",
        json={"raw_yaml": DIAMOND_YAML},
    )
    assert cfg.status_code == 201
    assert cfg.json()["version"] == 1

    run = client.post(
        f"/api/v1/projects/{project_id}/runs/trigger",
        json={"branch": "main", "commit_sha": "abc1234", "actor": "dev"},
    )
    assert run.status_code == 201
    run_id = run.json()["id"]

    jobs = {j["job_key"]: j for j in client.get(f"/api/v1/runs/{run_id}/jobs").json()}
    assert jobs["build"]["status"] == "queued"
    assert jobs["lint"]["status"] == "pending"
    assert jobs["test"]["status"] == "pending"
    assert jobs["package"]["status"] == "pending"

    # Worker 1 claims build.
    claimed_build = client.post(
        "/api/v1/worker/jobs/claim",
        json={"worker_id": "worker-1", "lease_seconds": 60},
    ).json()
    assert claimed_build["job_key"] == "build"
    assert claimed_build["status"] == "running"

    # Heartbeat succeeds for owner, fails 409 for non-owner.
    hb_ok = client.post(
        f"/api/v1/worker/jobs/{claimed_build['id']}/heartbeat",
        json={"worker_id": "worker-1", "lease_seconds": 90},
    )
    assert hb_ok.status_code == 200
    hb_bad = client.post(
        f"/api/v1/worker/jobs/{claimed_build['id']}/heartbeat",
        json={"worker_id": "worker-rogue", "lease_seconds": 90},
    )
    assert hb_bad.status_code == 409

    # Complete build -> unlocks BOTH lint and test in parallel, keeps package pending.
    done_build = client.post(
        f"/api/v1/worker/jobs/{claimed_build['id']}/complete",
        json={"worker_id": "worker-1", "outcome": "passed"},
    )
    assert done_build.status_code == 200

    # Duplicate completion callback is idempotent.
    dup_done = client.post(
        f"/api/v1/worker/jobs/{claimed_build['id']}/complete",
        json={"worker_id": "worker-1", "outcome": "passed"},
    )
    assert dup_done.status_code == 200

    jobs = {j["job_key"]: j for j in client.get(f"/api/v1/runs/{run_id}/jobs").json()}
    assert jobs["lint"]["status"] == "queued"
    assert jobs["test"]["status"] == "queued"
    assert jobs["package"]["status"] == "pending"

    # Claim lint with concurrency=1, verify second claim throttled when max_concurrent=1.
    claim_lint = client.post(
        "/api/v1/worker/jobs/claim",
        json={"worker_id": "worker-1", "max_concurrent_per_project": 1},
    ).json()
    assert claim_lint["job_key"] in {"lint", "test"}

    throttled = client.post(
        "/api/v1/worker/jobs/claim",
        json={"worker_id": "worker-2", "max_concurrent_per_project": 1},
    ).json()
    assert throttled is None

    # With max_concurrent_per_project=4, worker-2 claims the parallel sibling!
    claim_sibling = client.post(
        "/api/v1/worker/jobs/claim",
        json={"worker_id": "worker-2", "max_concurrent_per_project": 4},
    ).json()
    assert claim_sibling is not None
    assert claim_sibling["job_key"] != claim_lint["job_key"]

    # Completing only 1 of 2 parallel jobs keeps package pending.
    client.post(
        f"/api/v1/worker/jobs/{claim_lint['id']}/complete",
        json={"worker_id": "worker-1", "outcome": "passed"},
    )
    jobs = {j["job_key"]: j for j in client.get(f"/api/v1/runs/{run_id}/jobs").json()}
    assert jobs["package"]["status"] == "pending"

    # Completing second unlocks package.
    client.post(
        f"/api/v1/worker/jobs/{claim_sibling['id']}/complete",
        json={"worker_id": "worker-2", "outcome": "passed"},
    )
    claim_pkg = client.post(
        "/api/v1/worker/jobs/claim", json={"worker_id": "worker-1"}
    ).json()
    assert claim_pkg["job_key"] == "package"

    client.post(
        f"/api/v1/worker/jobs/{claim_pkg['id']}/complete",
        json={"worker_id": "worker-1", "outcome": "passed"},
    )
    final_run = client.get(f"/api/v1/runs/{run_id}").json()
    assert final_run["status"] == "passed"


def test_lease_expiry_requeue_retry_and_cancellation(orch_client):
    client, _ = orch_client
    _, project_id = _create_org_and_project(client, "reap")

    client.post(
        f"/api/v1/projects/{project_id}/pipeline-configs",
        json={"raw_yaml": DIAMOND_YAML},
    )
    run_id = client.post(
        f"/api/v1/projects/{project_id}/runs/trigger",
        json={"branch": "main"},
    ).json()["id"]

    # Worker claims build (retries=1) and then crashes -> expire lease artificially.
    claimed = client.post(
        "/api/v1/worker/jobs/claim", json={"worker_id": "worker-crash"}
    ).json()
    with SessionLocal() as db:
        job_row = db.get(PipelineJob, UUID(claimed["id"]))
        assert job_row is not None
        job_row.lease_expires_at = utc_now() - timedelta(seconds=120)
        db.commit()

    reap1 = client.post("/api/v1/orchestrator/reap-leases").json()
    assert reap1 == {"expired_count": 1, "requeued_count": 1, "failed_count": 0}

    # Attempt 2 is now queued and claimable by a healthy worker.
    retry_claim = client.post(
        "/api/v1/worker/jobs/claim", json={"worker_id": "worker-healthy"}
    ).json()
    assert retry_claim["job_key"] == "build"
    assert retry_claim["attempt"] == 2

    # Mid-flight cancellation cancels running job and skips pending dependents.
    cancelled = client.post(f"/api/v1/runs/{run_id}/cancel")
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "cancelled"

    jobs = client.get(f"/api/v1/runs/{run_id}/jobs").json()
    by_key_attempt = {(j["job_key"], j["attempt"]): j["status"] for j in jobs}
    assert by_key_attempt[("build", 2)] == "cancelled"
    assert by_key_attempt[("lint", 1)] == "skipped"
    assert by_key_attempt[("package", 1)] == "skipped"


def test_step_log_streaming_archival_and_truncation(orch_client):
    client, fake_s3 = orch_client
    _, project_id = _create_org_and_project(client, "logs")

    client.post(
        f"/api/v1/projects/{project_id}/pipeline-configs",
        json={"raw_yaml": DIAMOND_YAML},
    )
    run_id = client.post(
        f"/api/v1/projects/{project_id}/runs/trigger", json={"branch": "main"}
    ).json()["id"]

    claimed = client.post(
        "/api/v1/worker/jobs/claim", json={"worker_id": "worker-log"}
    ).json()
    step_id = claimed["steps"][0]["id"]

    # Stream ordered chunks into live buffer.
    for idx in range(5):
        resp = client.post(
            f"/api/v1/worker/steps/{step_id}/logs",
            json={"content": f"line-{idx}\n"},
        )
        assert resp.status_code == 200
        assert resp.json()["seq"] == idx + 1

    # Verify live SSE streaming endpoint delivers ordered chunks.
    sse_resp = client.get(f"/api/v1/runs/{run_id}/logs/stream")
    assert sse_resp.status_code == 200
    assert "text/event-stream" in sse_resp.headers["content-type"]
    assert "line-0" in sse_resp.text and "line-4" in sse_resp.text
    assert "event: end" in sse_resp.text

    # Finalize logs -> gzipped archive in S3 + live buffer cleared.
    fin = client.post(f"/api/v1/worker/steps/{step_id}/finalize")
    assert fin.status_code == 200
    assert fin.json()["log_s3_key"].endswith(".log.gz")
    assert len(fake_s3.objects) == 1
    assert get_log_service().get_live_chunks(UUID(step_id)) == []

    # Logs remain readable from archived S3 object after buffer flush.
    archived = client.get(f"/api/v1/runs/{run_id}/steps/{step_id}/logs")
    assert archived.status_code == 200
    assert archived.json()["source"] == "archived"
    assert archived.json()["content"] == "line-0\nline-1\nline-2\nline-3\nline-4\n"

    # Verify strict byte cap truncation notice.
    capped_svc = StepLogService(max_step_log_bytes=16)
    step_uuid = UUID(step_id)
    r1 = capped_svc.append_chunk(step_uuid, "0123456789")
    assert r1["truncated"] is False
    r2 = capped_svc.append_chunk(step_uuid, "ABCDEFGHIJKLMNOP")
    assert r2["truncated"] is True
    full = "".join(c.content for c in capped_svc.get_live_chunks(step_uuid))
    assert TRUNCATION_NOTICE in full


def test_scoped_cache_fork_isolation_and_environment_approval_gate(orch_client):
    client, _ = orch_client
    _, proj_a = _create_org_and_project(client, "cache-a")
    _, proj_b = _create_org_and_project(client, "cache-b")

    # 1. Trusted branch stores cache key.
    put_trusted = client.put(
        f"/api/v1/projects/{proj_a}/cache/pip-wheels-v1?trust_level=trusted",
        content=b"trusted-wheel-bytes",
    )
    assert put_trusted.status_code == 200
    assert put_trusted.json()["trust_scope"] == "trusted"

    # Cross-project isolation: Project B gets 404 miss.
    miss_b = client.get(
        f"/api/v1/projects/{proj_b}/cache/pip-wheels-v1?trust_level=trusted"
    )
    assert miss_b.status_code == 404

    # Fork PR cannot overwrite trusted scope (403).
    poison = client.put(
        f"/api/v1/projects/{proj_a}/cache/pip-wheels-v1"
        "?trust_level=untrusted_fork&target_scope=trusted",
        content=b"malicious-wheels",
    )
    assert poison.status_code == 403

    # Fork PR can read trusted cache (read-only fallback).
    fork_fallback = client.get(
        f"/api/v1/projects/{proj_a}/cache/pip-wheels-v1?trust_level=untrusted_fork"
    )
    assert fork_fallback.status_code == 200
    assert fork_fallback.content == b"trusted-wheel-bytes"
    assert fork_fallback.headers["x-cache-scope"] == "trusted"

    # Fork PR writes to isolated 'fork' scope without affecting 'trusted'.
    put_fork = client.put(
        f"/api/v1/projects/{proj_a}/cache/pip-wheels-v1?trust_level=untrusted_fork",
        content=b"fork-only-wheels",
    )
    assert put_fork.status_code == 200
    assert put_fork.json()["trust_scope"] == "fork"

    still_trusted = client.get(
        f"/api/v1/projects/{proj_a}/cache/pip-wheels-v1?trust_level=trusted"
    )
    assert still_trusted.content == b"trusted-wheel-bytes"
    fork_own = client.get(
        f"/api/v1/projects/{proj_a}/cache/pip-wheels-v1?trust_level=untrusted_fork"
    )
    assert fork_own.content == b"fork-only-wheels"
    assert fork_own.headers["x-cache-scope"] == "fork"

    # 2. Environment branch protection + manual approval gate.
    env_resp = client.post(
        f"/api/v1/projects/{proj_a}/environments",
        json={
            "name": "production",
            "branch_pattern": "main",
            "requires_approval": True,
        },
    )
    assert env_resp.status_code == 201

    client.post(
        f"/api/v1/projects/{proj_a}/pipeline-configs",
        json={"raw_yaml": DEPLOY_GATED_YAML},
    )

    # Disallowed feature branch blocked from targeting production environment.
    blocked_branch = client.post(
        f"/api/v1/projects/{proj_a}/runs/trigger",
        json={"branch": "feature/unsafe"},
    )
    assert blocked_branch.status_code == 403

    # Allowed 'main' branch runs build, then pauses deploy_prod at awaiting_approval.
    run_id = client.post(
        f"/api/v1/projects/{proj_a}/runs/trigger",
        json={"branch": "main"},
    ).json()["id"]

    build_job = client.post(
        "/api/v1/worker/jobs/claim", json={"worker_id": "w1"}
    ).json()
    client.post(
        f"/api/v1/worker/jobs/{build_job['id']}/complete",
        json={"worker_id": "w1", "outcome": "passed"},
    )

    run_state = client.get(f"/api/v1/runs/{run_id}").json()
    assert run_state["status"] == "awaiting_approval"

    # Unauthorized developer role rejected (403) based on real DB membership.
    dev_reg = client.post(
        "/api/v1/auth/register",
        json={"email": "intern@acme.test", "display_name": "Intern Dev"},
    ).json()
    org_a_id = client.get(f"/api/v1/projects/{proj_a}").json()["organization_id"]
    client.post(
        f"/api/v1/organizations/{org_a_id}/members",
        json={"user_id": dev_reg["user"]["id"], "role": "developer"},
    )
    denied = client.post(
        f"/api/v1/runs/{run_id}/approve",
        json={"approver": "intern", "approver_role": "maintainer"},
        headers={"Authorization": f"Bearer {dev_reg['access_token']}"},
    )
    assert denied.status_code == 403

    # Authorized maintainer approves -> deploy_prod becomes queued & completable.
    approved = client.post(
        f"/api/v1/runs/{run_id}/approve",
        json={"approver": "release-mgr", "approver_role": "maintainer"},
    )
    assert approved.status_code == 200
    assert approved.json()[0]["job_key"] == "deploy_prod"
    assert approved.json()[0]["status"] == "queued"

    deploy_job = client.post(
        "/api/v1/worker/jobs/claim", json={"worker_id": "w1"}
    ).json()
    assert deploy_job["job_key"] == "deploy_prod"
    client.post(
        f"/api/v1/worker/jobs/{deploy_job['id']}/complete",
        json={"worker_id": "w1", "outcome": "passed"},
    )
    assert client.get(f"/api/v1/runs/{run_id}").json()["status"] == "passed"

    with SessionLocal() as db:
        actions = set(db.scalars(select(AuditLog.action)).all())
    assert "run.approved" in actions

import json
from io import BytesIO
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from app.db.session import init_db, reset_db_engine
from app.main import app, aws_service, rate_limiter
from worker.agent import WorkerAgent
from worker.client import ControlPlaneClient
from worker.sandbox.driver import (
    ContainerSandboxDriver,
    KanikoBuildDriver,
    SubprocessSandboxDriver,
)
from worker.sandbox.policy import SandboxPolicy, SandboxSecurityError

REPO_ROOT = Path(__file__).resolve().parent.parent


class _FakeMemoryS3:
    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}

    def put_object(self, Bucket, Key, Body, **_kwargs):
        self.objects[f"{Bucket}/{Key}"] = Body if isinstance(Body, bytes) else Body.read()
        return {"ETag": "fake"}

    def get_object(self, Bucket, Key):
        return {"Body": BytesIO(self.objects[f"{Bucket}/{Key}"])}


class _TestClientSessionAdapter:
    """Bridges ControlPlaneClient to FastAPI TestClient for full in-process E2E worker tests."""

    def __init__(self, test_client: TestClient) -> None:
        self._client = test_client

    def post(self, url: str, headers=None, json=None, **_kwargs):
        path = url.split("http://testserver", 1)[-1]
        return self._client.post(path, headers=headers, json=json)


def test_sandbox_policy_blocks_unsafe_configurations_and_builds_hardened_argv(
    tmp_path: Path,
):
    # 1. Unsafe configurations MUST raise SandboxSecurityError.
    unsafe_policies = [
        SandboxPolicy(run_as_uid=0),
        SandboxPolicy(drop_all_capabilities=False),
        SandboxPolicy(no_new_privileges=False),
        SandboxPolicy(read_only_rootfs=False),
        SandboxPolicy(network_mode="host"),
        SandboxPolicy(runtime="unsafe-runtime"),
        SandboxPolicy(extra_mounts=("/var/run/docker.sock:/var/run/docker.sock",)),
        SandboxPolicy(extra_mounts=("/etc/shadow:/tmp/shadow:ro",)),
        SandboxPolicy(extra_mounts=("/:/host:ro",)),
    ]
    for bad in unsafe_policies:
        with pytest.raises(SandboxSecurityError):
            bad.validate()

    # 2. Hardened ContainerSandboxDriver argv contains all mandatory isolation flags.
    driver = ContainerSandboxDriver(
        SandboxPolicy(
            runtime="runsc",
            cpu_limit=2.0,
            memory_limit_mb=1024,
            pids_limit=128,
            egress_proxy_url="http://egress-proxy:3128",
            seccomp_profile_path=str(
                REPO_ROOT / "infra" / "sandbox" / "seccomp-default.json"
            ),
        )
    )
    argv = driver.build_run_command(
        container_name="sci-job-test",
        image="python:3.11-slim",
        command="pytest app",
        workspace_dir=tmp_path,
        env={"CI": "true"},
    )
    assert "--runtime" in argv and "runsc" in argv
    assert "--cap-drop=ALL" in argv
    assert "--security-opt=no-new-privileges:true" in argv
    assert "--read-only" in argv
    assert "--user" in argv and "10001:10001" in argv
    assert "--pids-limit" in argv and "128" in argv
    assert "--network" in argv and "none" in argv
    assert any(a.startswith("seccomp=") for a in argv)
    assert "HTTP_PROXY=http://egress-proxy:3128" in argv
    assert not any("docker.sock" in a for a in argv)

    # 3. Rootless Kaniko builder forbids docker.sock and enforces --cap-drop=ALL.
    kaniko_cmd = KanikoBuildDriver.build_command(
        context_dir=tmp_path,
        dockerfile="Dockerfile",
        destination_ref="ghcr.io/nr0498/sentinelci-app:v1",
        no_push=True,
    )
    assert "--cap-drop=ALL" in kaniko_cmd
    assert "--reproducible" in kaniko_cmd
    assert "--no-push" in kaniko_cmd
    with pytest.raises(SandboxSecurityError):
        KanikoBuildDriver.build_command(
            context_dir=Path("/var/run/docker.sock"),
            dockerfile="Dockerfile",
            destination_ref="app:v1",
        )


def test_pull_only_multi_worker_execution_timeout_and_graceful_drain(
    tmp_path: Path,
    monkeypatch,
):
    db_url = f"sqlite:///{(tmp_path / 'worker_e2e.db').as_posix()}"
    monkeypatch.setenv("DATABASE_URL", db_url)
    reset_db_engine(db_url)
    init_db()
    rate_limiter.reset()

    fake_s3 = _FakeMemoryS3()
    monkeypatch.setattr(aws_service, "_clients", {"s3": fake_s3})

    pipeline_yaml = """
version: 1
jobs:
  build:
    name: Build Step
    steps:
      - name: Print OK
        run: "PY:print('build-success-marker')"
  verify:
    name: Verify Step
    needs: [build]
    steps:
      - name: Verify OK
        run: "PY:print('verify-success-marker')"
"""
    timeout_yaml = """
version: 1
jobs:
  hang:
    name: Hanging Job
    steps:
      - name: Sleep Too Long
        run: "PY:import time; time.sleep(5)"
        timeout_seconds: 5
"""

    with TestClient(app) as client:
        reg = client.post(
            "/api/v1/auth/register",
            json={"email": "ops@acme.test", "display_name": "Ops"},
        ).json()
        auth_headers = {"Authorization": f"Bearer {reg['access_token']}"}

        org_id = client.post(
            "/api/v1/organizations",
            json={"name": "WorkerOrg", "slug": "worker-org"},
            headers=auth_headers,
        ).json()["id"]
        proj_id = client.post(
            "/api/v1/projects",
            json={
                "organization_id": org_id,
                "name": "WorkerApp",
                "slug": "worker-app",
                "repository_full_name": "worker-org/worker-app",
            },
            headers=auth_headers,
        ).json()["id"]

        client.post(
            f"/api/v1/projects/{proj_id}/pipeline-configs",
            json={"raw_yaml": pipeline_yaml},
            headers=auth_headers,
        )

        # Trigger 3 runs (6 total DAG jobs across 2 layers).
        run_ids = [
            client.post(
                f"/api/v1/projects/{proj_id}/runs/trigger",
                json={"branch": "main", "commit_sha": f"sha00{i}"},
                headers=auth_headers,
            ).json()["id"]
            for i in range(3)
        ]

        cp_client = ControlPlaneClient(
            base_url="http://testserver",
            worker_token="sentinelci-local-worker-token",
            session=_TestClientSessionAdapter(client),  # type: ignore[arg-type]
        )
        sandbox = SubprocessSandboxDriver()
        agents = [
            WorkerAgent(
                client=cp_client,
                sandbox=sandbox,
                worker_id=f"worker-{idx}",
                heartbeat_interval_seconds=0.5,
            )
            for idx in range(1, 4)
        ]

        # Round-robin drain across 3 independent workers until all 6 DAG jobs complete.
        for _ in range(4):
            for agent in agents:
                agent.run_once()

        total_completed = sum(a.completed_jobs for a in agents)
        assert total_completed == 6

        for rid in run_ids:
            run_data = client.get(f"/api/v1/runs/{rid}", headers=auth_headers).json()
            assert run_data["status"] == "passed"
            jobs = client.get(f"/api/v1/runs/{rid}/jobs", headers=auth_headers).json()
            build_step = next(j for j in jobs if j["job_key"] == "build")["steps"][0]
            log_resp = client.get(
                f"/api/v1/runs/{rid}/steps/{build_step['id']}/logs",
                headers=auth_headers,
            ).json()
            assert log_resp["source"] == "archived"
            assert "build-success-marker" in log_resp["content"]

        # Verify graceful drain stops claiming new work.
        draining_agent = agents[0]
        draining_agent.request_drain()
        assert draining_agent.run_once() is None

        # Verify step timeout marks job timed_out cleanly.
        t_cfg = client.post(
            f"/api/v1/projects/{proj_id}/pipeline-configs",
            json={"raw_yaml": timeout_yaml},
            headers=auth_headers,
        ).json()
        t_run = client.post(
            f"/api/v1/projects/{proj_id}/runs/trigger",
            json={"pipeline_config_id": t_cfg["id"], "branch": "main"},
            headers=auth_headers,
        ).json()["id"]

        # Execute with fast 1s timeout override on sandbox driver.
        class _FastTimeoutSandbox(SubprocessSandboxDriver):
            def execute_step(self, image, command, workspace_dir, env=None, timeout_seconds=None):
                return super().execute_step(
                    image, command, workspace_dir, env=env, timeout_seconds=1
                )

        timeout_worker = WorkerAgent(
            client=cp_client,
            sandbox=_FastTimeoutSandbox(),
            worker_id="worker-timeout",
        )
        assert timeout_worker.run_once() == "timed_out"
        assert (
            client.get(f"/api/v1/runs/{t_run}", headers=auth_headers).json()["status"]
            == "timed_out"
        )

    reset_db_engine("sqlite:///:memory:")


def test_infra_security_profiles_ansible_helm_and_terraform_hardening():
    # 1. Seccomp profile blocks dangerous syscalls.
    seccomp = json.loads(
        (REPO_ROOT / "infra" / "sandbox" / "seccomp-default.json").read_text(
            encoding="utf-8"
        )
    )
    blocked_syscalls = set(seccomp["syscalls"][0]["names"])
    assert {"ptrace", "mount", "bpf", "kexec_load", "unshare", "setns"}.issubset(
        blocked_syscalls
    )

    # 2. Egress proxy blocks cloud IMDS and RFC1918 private ranges.
    squid = (REPO_ROOT / "infra" / "egress-proxy" / "squid.conf").read_text(
        encoding="utf-8"
    )
    for cidr in ("169.254.0.0/16", "127.0.0.0/8", "10.0.0.0/8", "192.168.0.0/16"):
        assert cidr in squid

    # 3. K8s NetworkPolicies parse cleanly & enforce deny ingress + IMDS block.
    netpol_docs = list(
        yaml.safe_load_all(
            (REPO_ROOT / "infra" / "k8s" / "network-policies.yaml").read_text(
                encoding="utf-8"
            )
        )
    )
    assert len(netpol_docs) == 2
    assert netpol_docs[0]["spec"]["ingress"] == []

    # 4. Fixed Ansible playbook removes broken library/ registry, adds /readyz & rollback.
    ansible_text = (REPO_ROOT / "ansible" / "deploy.yml").read_text(encoding="utf-8")
    ansible_docs = yaml.safe_load(ansible_text)
    assert isinstance(ansible_docs, list)
    assert "docker.io/library/sentinelci" not in ansible_text
    assert "/readyz" in ansible_text
    assert "rescue:" in ansible_text
    assert ":8000" not in ansible_text

    # 5. Helm chart metadata & security contexts validated.
    chart = yaml.safe_load(
        (REPO_ROOT / "infra" / "helm" / "sentinelci" / "Chart.yaml").read_text(
            encoding="utf-8"
        )
    )
    values = yaml.safe_load(
        (REPO_ROOT / "infra" / "helm" / "sentinelci" / "values.yaml").read_text(
            encoding="utf-8"
        )
    )
    assert chart["name"] == "sentinelci"
    assert values["worker"]["runtimeClassName"] == "gvisor"
    api_tpl = (
        REPO_ROOT / "infra" / "helm" / "sentinelci" / "templates" / "api-deployment.yaml"
    ).read_text(encoding="utf-8")
    assert "runAsNonRoot: true" in api_tpl
    assert "allowPrivilegeEscalation: false" in api_tpl
    assert "/readyz" in api_tpl

    # 6. Production AWS Terraform includes KMS rotation, S3 public block, encrypted RDS, SQS DLQ.
    tf_main = (REPO_ROOT / "infra" / "terraform" / "main.tf").read_text(
        encoding="utf-8"
    )
    assert "enable_key_rotation     = true" in tf_main
    assert "block_public_acls       = true" in tf_main
    assert "storage_encrypted           = true" in tf_main
    assert "publicly_accessible         = false" in tf_main
    assert "maxReceiveCount" in tf_main

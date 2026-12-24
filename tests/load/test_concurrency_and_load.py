"""Multi-tenant concurrency & latency validation test (OBJ-031)."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.db.session import init_db, reset_db_engine
from app.main import app


def test_five_tenant_concurrent_api_isolation_and_latency(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "concurrency-load.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("RATE_LIMIT_ENABLED", "false")
    reset_db_engine(f"sqlite:///{db_file}")
    init_db()

    with TestClient(app) as client:
        tenants: list[dict[str, str]] = []
        for idx in range(5):
            reg = client.post(
                "/api/v1/auth/register",
                json={"email": f"t{idx}@load.dev", "display_name": f"Tenant {idx}"},
            ).json()
            hdrs = {"Authorization": f"Bearer {reg['access_token']}"}
            org = client.post(
                "/api/v1/organizations",
                headers=hdrs,
                json={"name": f"Load Org {idx}", "slug": f"load-org-{idx}"},
            ).json()
            proj = client.post(
                "/api/v1/projects",
                headers=hdrs,
                json={
                    "organization_id": org["id"],
                    "name": f"Project {idx}",
                    "slug": f"proj-{idx}",
                    "repository_full_name": f"load-org-{idx}/proj-{idx}",
                },
            ).json()
            tenants.append(
                {
                    "idx": str(idx),
                    "token": reg["access_token"],
                    "org_id": org["id"],
                    "project_id": proj["id"],
                }
            )

        latencies_ms: list[float] = []
        errors: list[str] = []

        def _tenant_burst(tenant: dict[str, str], iteration: int) -> None:
            hdrs = {"Authorization": f"Bearer {tenant['token']}"}
            t0 = time.perf_counter()
            r_create = client.post(
                f"/api/v1/projects/{tenant['project_id']}/runs",
                headers=hdrs,
                json={
                    "branch": "main",
                    "commit_sha": f"sha{tenant['idx']}{iteration:03d}",
                    "tests_status": "passed",
                    "lint_status": "passed",
                    "coverage_percent": 90.0,
                    "evidence_complete": True,
                },
            )
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            if r_create.status_code != 201:
                errors.append(f"create failed: {r_create.status_code} {r_create.text}")
                return

            # Confirm tenant only sees its own projects (zero cross-tenant leakage)
            r_list = client.get("/api/v1/projects?limit=100", headers=hdrs)
            if r_list.status_code != 200:
                errors.append(f"list failed: {r_list.status_code}")
                return
            returned_ids = {p["id"] for p in r_list.json()["items"]}
            if returned_ids != {tenant["project_id"]}:
                errors.append(
                    f"cross-tenant leak for tenant {tenant['idx']}: {returned_ids}"
                )

        # Execute 25 concurrent run submissions & isolation checks across 5 tenants
        tasks = [(tenant, i) for tenant in tenants for i in range(5)]
        with ThreadPoolExecutor(max_workers=5) as pool:
            futures = [pool.submit(_tenant_burst, t, i) for t, i in tasks]
            for fut in futures:
                fut.result()

        assert not errors, f"Concurrency/isolation errors: {errors}"
        assert len(latencies_ms) == 25
        latencies_ms.sort()
        p95 = latencies_ms[int(len(latencies_ms) * 0.95) - 1]
        assert p95 < 1000.0, f"Unexpectedly slow p95 in local test: {p95:.1f}ms"

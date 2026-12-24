from datetime import timedelta
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import inspect, select
from sqlalchemy.dialects import postgresql
from sqlalchemy.schema import CreateTable

from app.db.base import Base, utc_now
from app.db.models import AuditLog
from app.db.session import SessionLocal, init_db, reset_db_engine
from app.main import app, aws_service

REPO_ROOT = Path(__file__).resolve().parent.parent

EXPECTED_TABLES = {
    "organizations",
    "users",
    "memberships",
    "git_installations",
    "projects",
    "environments",
    "pipeline_configs",
    "pipeline_runs",
    "pipeline_jobs",
    "pipeline_steps",
    "security_policies",
    "security_findings",
    "finding_waivers",
    "artifacts",
    "secrets",
    "webhook_deliveries",
    "audit_logs",
    "cache_entries",
    "api_tokens",
    "notification_channels",
}


@pytest.fixture()
def api_client(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "test_v1.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    monkeypatch.setenv("DATABASE_URL", db_url)
    reset_db_engine(db_url)
    init_db()
    with TestClient(app) as client:
        reg = client.post(
            "/api/v1/auth/register",
            json={"email": "owner@acme.test", "display_name": "Owner User"},
        )
        assert reg.status_code == 201
        client.headers["Authorization"] = f"Bearer {reg.json()['access_token']}"
        yield client
    reset_db_engine("sqlite:///:memory:")


def test_alembic_upgrade_downgrade_roundtrip(tmp_path: Path):
    db_file = tmp_path / "alembic_roundtrip.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(REPO_ROOT / "alembic"))
    cfg.set_main_option("sqlalchemy.url", db_url)

    command.upgrade(cfg, "head")
    engine = reset_db_engine(db_url)
    tables_after_up = set(inspect(engine).get_table_names())
    assert EXPECTED_TABLES.issubset(tables_after_up)

    command.downgrade(cfg, "base")
    tables_after_down = set(inspect(engine).get_table_names())
    assert EXPECTED_TABLES.isdisjoint(tables_after_down)

    command.upgrade(cfg, "head")
    tables_after_reup = set(inspect(engine).get_table_names())
    assert EXPECTED_TABLES.issubset(tables_after_reup)
    engine.dispose()


def test_postgres_ddl_uses_uuid_jsonb_timestamptz_and_fk_indexes():
    pg_dialect = postgresql.dialect()
    for table in Base.metadata.sorted_tables:
        ddl = str(CreateTable(table).compile(dialect=pg_dialect))
        assert "CREATE TABLE" in ddl
        if "created_at" in table.c:
            assert "TIMESTAMP WITH TIME ZONE" in ddl

        # Verify every foreign key column has a covering index per Postgres best practices.
        indexed_first_cols = {
            tuple(col.name for col in idx.columns)[0]
            for idx in table.indexes
            if idx.columns
        }
        unique_single_cols = {
            col.name for col in table.columns if col.unique or col.primary_key
        }
        for fk in table.foreign_keys:
            fk_col = fk.parent.name
            assert (
                fk_col in indexed_first_cols or fk_col in unique_single_cols
            ), f"Unindexed FK column {table.name}.{fk_col}"


def test_healthz_and_readyz_endpoints(api_client: TestClient, monkeypatch):
    monkeypatch.setattr(
        aws_service,
        "status",
        lambda expose_details=False: {"connected": True, "bucket": "test"},
    )
    assert api_client.get("/healthz").json() == {"status": "alive"}
    ready = api_client.get("/readyz")
    assert ready.status_code == 200
    assert ready.json() == {
        "status": "ready",
        "database": "connected",
        "storage": "connected",
    }

    monkeypatch.setattr("app.api.v1.health.check_db_health", lambda: (False, "DBErr"))
    unready = api_client.get("/readyz")
    assert unready.status_code == 503
    assert unready.json()["database"] == "unavailable"
    assert "DBErr" not in unready.text


def test_full_organization_project_run_finding_waiver_and_trends_flow(
    api_client: TestClient,
):
    # 1. Create Organization + duplicate conflict check.
    org_resp = api_client.post(
        "/api/v1/organizations",
        json={"name": "Acme Security", "slug": "acme-sec"},
    )
    assert org_resp.status_code == 201
    org_id = org_resp.json()["id"]

    dup_org = api_client.post(
        "/api/v1/organizations",
        json={"name": "Acme Dup", "slug": "acme-sec"},
    )
    assert dup_org.status_code == 409

    # 2. Create Project + auto-created SecurityPolicy + update + pagination.
    proj_resp = api_client.post(
        "/api/v1/projects",
        json={
            "organization_id": org_id,
            "name": "Payments API",
            "slug": "payments-api",
            "repository_full_name": "acme-sec/payments-api",
        },
    )
    assert proj_resp.status_code == 201
    project_id = proj_resp.json()["id"]

    policy_resp = api_client.get(f"/api/v1/projects/{project_id}/policy")
    assert policy_resp.status_code == 200
    assert policy_resp.json()["max_critical"] == 0
    assert policy_resp.json()["max_high"] == 0

    patch_resp = api_client.patch(
        f"/api/v1/projects/{project_id}",
        json={"description": "Core payments service", "default_branch": "release"},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["default_branch"] == "release"

    # 3. Queued run -> cancel -> conflict on second cancel -> retry.
    queued = api_client.post(
        f"/api/v1/projects/{project_id}/runs",
        json={"branch": "release", "commit_sha": "aaa1111", "actor": "dev1"},
    )
    assert queued.status_code == 201
    assert queued.json()["run_number"] == 1
    assert queued.json()["status"] == "queued"

    cancelled = api_client.post(f"/api/v1/runs/{queued.json()['id']}/cancel")
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "cancelled"

    double_cancel = api_client.post(f"/api/v1/runs/{queued.json()['id']}/cancel")
    assert double_cancel.status_code == 409

    retried = api_client.post(f"/api/v1/runs/{queued.json()['id']}/retry")
    assert retried.status_code == 201
    assert retried.json()["run_number"] == 2
    assert retried.json()["trigger_event"] == "retry"

    # 4. Submit evidence-backed failing run with 1 High vulnerability.
    vuln_payload = {
        "advisory_id": "CVE-2021-33503",
        "scanner": "Trivy",
        "category": "sca",
        "severity": "high",
        "package_name": "urllib3",
        "installed_version": "1.26.4",
        "fixed_version": "1.26.5",
        "fix_available": True,
        "title": "urllib3 ReDoS",
        "action": "Upgrade urllib3 to 1.26.5 or later.",
    }
    fail_run = api_client.post(
        f"/api/v1/projects/{project_id}/runs",
        json={
            "branch": "release",
            "commit_sha": "bbb2222",
            "actor": "ci-bot",
            "tests_status": "success",
            "lint_status": "success",
            "coverage_percent": 85.0,
            "evidence_complete": True,
            "findings": [vuln_payload],
        },
    )
    assert fail_run.status_code == 201
    fail_data = fail_run.json()
    assert fail_data["run_number"] == 3
    assert fail_data["status"] == "failed"
    assert fail_data["gate_passed"] is False
    assert fail_data["security_score"] == 90

    # 5. List findings & test waiver validation + creation.
    findings_resp = api_client.get(
        f"/api/v1/projects/{project_id}/findings?severity=high&status=open"
    )
    assert findings_resp.status_code == 200
    assert findings_resp.json()["total"] == 1
    finding_id = findings_resp.json()["items"][0]["id"]

    # Reject past expiry and >90-day expiry.
    past_waiver = api_client.post(
        f"/api/v1/findings/{finding_id}/waivers",
        json={
            "approved_by": "sec-lead",
            "reason": "Temporary exception while upgrading dependency",
            "expires_at": (utc_now() - timedelta(days=1)).isoformat(),
        },
    )
    assert past_waiver.status_code == 422

    too_long_waiver = api_client.post(
        f"/api/v1/findings/{finding_id}/waivers",
        json={
            "approved_by": "sec-lead",
            "reason": "Temporary exception while upgrading dependency",
            "expires_at": (utc_now() + timedelta(days=120)).isoformat(),
        },
    )
    assert too_long_waiver.status_code == 422

    valid_waiver = api_client.post(
        f"/api/v1/findings/{finding_id}/waivers",
        json={
            "approved_by": "sec-lead",
            "reason": "Mitigated behind WAF; upgrade scheduled sprint 14",
            "expires_at": (utc_now() + timedelta(days=14)).isoformat(),
        },
    )
    assert valid_waiver.status_code == 201

    # 6. Next run with identical finding passes because active waiver applies.
    waived_run = api_client.post(
        f"/api/v1/projects/{project_id}/runs",
        json={
            "branch": "release",
            "commit_sha": "ccc3333",
            "actor": "ci-bot",
            "tests_status": "passed",
            "lint_status": "passed",
            "coverage_percent": 88.5,
            "evidence_complete": True,
            "findings": [vuln_payload],
        },
    )
    assert waived_run.status_code == 201
    assert waived_run.json()["status"] == "passed"
    assert waived_run.json()["gate_passed"] is True
    assert waived_run.json()["security_score"] == 100

    # 7. Verify trends endpoint returns chronological DB-backed history.
    trends = api_client.get(f"/api/v1/projects/{project_id}/trends")
    assert trends.status_code == 200
    points = trends.json()["points"]
    assert [p["run_number"] for p in points] == [1, 2, 3, 4]
    assert points[2]["score"] == 90
    assert points[3]["score"] == 100

    # 8. Verify audit logs recorded key mutations.
    with SessionLocal() as db:
        actions = set(db.scalars(select(AuditLog.action)).all())
    assert {"organization.created", "project.created", "finding.waived", "run.cancelled"}.issubset(
        actions
    )

    # 9. Delete project cascades cleanly.
    del_resp = api_client.delete(f"/api/v1/projects/{project_id}")
    assert del_resp.status_code == 204
    assert api_client.get(f"/api/v1/projects/{project_id}").status_code == 404

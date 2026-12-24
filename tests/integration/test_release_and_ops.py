"""Milestone 10 tests: self-CD workflow, staging/prod separation, smoke verifier, offboarding."""

from __future__ import annotations

import importlib.util
import re
import sys
from datetime import timedelta
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.db.base import utc_now
from app.db.models import ApiToken, AuditLog, CacheEntry, Project, WebhookDelivery
from app.db.session import SessionLocal, init_db, reset_db_engine
from app.main import app, aws_service
from app.services.retention_service import prune_expired_records

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _load_smoke_module():
    spec = importlib.util.spec_from_file_location(
        "smoke_deploy_mod", REPO_ROOT / "scripts" / "smoke_deploy.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["smoke_deploy_mod"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_release_workflow_pins_actions_and_enforces_staging_to_prod_gates() -> None:
    wf_path = REPO_ROOT / ".github" / "workflows" / "release.yml"
    raw = wf_path.read_text(encoding="utf-8")
    data = yaml.safe_load(raw)

    jobs = data["jobs"]
    assert {"verify-and-build", "deploy-staging", "deploy-production"}.issubset(jobs.keys())
    assert jobs["deploy-staging"]["environment"] == "staging"
    assert jobs["deploy-production"]["environment"] == "production"
    assert "deploy-staging" in jobs["deploy-production"]["needs"]

    # Every GitHub Action reference must be pinned to a 40-char immutable commit SHA
    uses_refs = re.findall(r"uses:\s*([^\s#]+)", raw)
    assert uses_refs
    for ref in uses_refs:
        assert re.search(r"@[0-9a-f]{40}$", ref), f"Action not SHA-pinned: {ref}"

    assert "--atomic" in raw
    assert "cosign sign" in raw
    assert "smoke_deploy.py" in raw


def test_staging_and_production_iac_overlays_have_zero_shared_resources() -> None:
    tf_dir = REPO_ROOT / "infra" / "terraform" / "environments"
    staging_vars = (tf_dir / "staging.tfvars").read_text(encoding="utf-8")
    prod_vars = (tf_dir / "production.tfvars").read_text(encoding="utf-8")
    assert "10.20.0.0/16" in staging_vars and "10.30.0.0/16" in prod_vars
    assert "sentinelci_staging" in staging_vars and "sentinelci_prod" in prod_vars

    staging_backend = (tf_dir / "staging.backend.hcl").read_text(encoding="utf-8")
    prod_backend = (tf_dir / "production.backend.hcl").read_text(encoding="utf-8")
    assert "encrypt        = true" in staging_backend
    assert "encrypt        = true" in prod_backend
    assert "sentinelci-tfstate-staging" in staging_backend
    assert "sentinelci-tfstate-production" in prod_backend

    helm_dir = REPO_ROOT / "infra" / "helm" / "sentinelci"
    helm_staging = yaml.safe_load((helm_dir / "values-staging.yaml").read_text(encoding="utf-8"))
    helm_prod = yaml.safe_load((helm_dir / "values-production.yaml").read_text(encoding="utf-8"))

    assert helm_staging["ingress"]["host"] != helm_prod["ingress"]["host"]
    assert helm_staging["ingress"]["tlsSecretName"] != helm_prod["ingress"]["tlsSecretName"]
    assert helm_staging["api"]["existingSecretName"] != helm_prod["api"]["existingSecretName"]
    assert (
        helm_staging["worker"]["existingSecretName"]
        != helm_prod["worker"]["existingSecretName"]
    )
    assert helm_prod["worker"]["runtimeClassName"] == "gvisor"
    assert helm_prod["worker"]["trivyDbCache"]["enabled"] is True


def test_post_deploy_smoke_verifier_passes_against_app_and_enforces_https(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "smoke.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    reset_db_engine(f"sqlite:///{db_file}")
    init_db()

    smoke_mod = _load_smoke_module()
    monkeypatch.setattr(
        aws_service,
        "status",
        lambda expose_details=False: {"connected": True, "bucket": "test"},
    )
    with TestClient(app) as client:
        report = smoke_mod.verify_deployment(
            "http://testserver", require_https=False, session=client
        )
        assert report.passed is True, f"Smoke checks failed: {report.failures}"
        assert len(report.checks) == 5

        https_fail = smoke_mod.verify_deployment(
            "http://testserver", require_https=True, session=client
        )
        assert https_fail.passed is False
        assert any("HTTPS" in f for f in https_fail.failures)


def test_tenant_offboarding_and_data_retention_pruning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "offboard.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    reset_db_engine(f"sqlite:///{db_file}")
    init_db()

    with TestClient(app) as client:
        owner = client.post(
            "/api/v1/auth/register",
            json={"email": "owner@offboard.io", "display_name": "Owner"},
        ).json()
        owner_hdrs = {"Authorization": f"Bearer {owner['access_token']}"}

        admin = client.post(
            "/api/v1/auth/register",
            json={"email": "admin@offboard.io", "display_name": "Admin"},
        ).json()
        admin_hdrs = {"Authorization": f"Bearer {admin['access_token']}"}

        org = client.post(
            "/api/v1/organizations",
            headers=owner_hdrs,
            json={"name": "Offboard Org", "slug": "offboard-org"},
        ).json()
        org_id = org["id"]

        client.post(
            f"/api/v1/organizations/{org_id}/members",
            headers=owner_hdrs,
            json={"user_id": admin["user"]["id"], "role": "admin"},
        )
        proj = client.post(
            "/api/v1/projects",
            headers=owner_hdrs,
            json={
                "organization_id": org_id,
                "name": "Temp Proj",
                "slug": "temp-proj",
                "repository_full_name": "offboard-org/temp-proj",
            },
        ).json()
        client.post(
            "/api/v1/auth/tokens",
            headers=owner_hdrs,
            json={"name": "org-tok", "organization_id": org_id},
        )

        # Admin cannot delete organization (owner-only -> 403)
        denied = client.delete(f"/api/v1/organizations/{org_id}", headers=admin_hdrs)
        assert denied.status_code == 403

        # Seed expired retention records before offboarding
        now = utc_now()
        with SessionLocal() as db:
            proj_row = db.scalars(select(Project)).first()
            assert proj_row is not None
            db.add(
                CacheEntry(
                    organization_id=proj_row.organization_id,
                    project_id=proj_row.id,
                    trust_scope="trusted",
                    cache_key="expired-key",
                    object_key="caches/expired",
                    size_bytes=128,
                    sha256="b" * 64,
                    expires_at=now - timedelta(days=1),
                )
            )
            db.add(
                WebhookDelivery(
                    provider="github",
                    delivery_id="old-delivery-1",
                    event_type="push",
                    status="processed",
                    payload_sha256="d" * 64,
                    received_at=now - timedelta(days=60),
                )
            )
            db.add(
                ApiToken(
                    user_id=proj_row.organization.memberships[0].user_id,
                    organization_id=None,
                    name="ancient-revoked",
                    token_prefix="sci_old1",
                    token_hash="c" * 64,
                    scopes=["read"],
                    revoked_at=now - timedelta(days=120),
                )
            )
            db.commit()

            pruned = prune_expired_records(db, now=now)
            assert pruned["expired_caches_deleted"] == 1
            assert pruned["stale_webhooks_deleted"] == 1
            assert pruned["stale_tokens_deleted"] == 1

        # Owner offboards organization -> cascades projects & org tokens, preserves audit log
        deleted = client.delete(f"/api/v1/organizations/{org_id}", headers=owner_hdrs)
        assert deleted.status_code == 200
        body = deleted.json()
        assert body["projects_deleted"] == 1
        assert body["org_tokens_deleted"] == 1

        # Confirm project is gone and final audit log survived
        assert client.get(f"/api/v1/projects/{proj['id']}", headers=owner_hdrs).status_code in {
            403,
            404,
        }
        with SessionLocal() as db:
            audit = db.scalar(
                select(AuditLog).where(AuditLog.action == "organization.offboarded")
            )
            assert audit is not None
            assert audit.resource_id == org_id

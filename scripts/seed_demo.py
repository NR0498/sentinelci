"""Idempotent Option B demo workspace seeder for live SentinelCI Control Plane deployments."""

from __future__ import annotations

import hashlib
import sys
from datetime import timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from app.db.base import utc_now  # noqa: E402
from app.db.models import (  # noqa: E402
    Environment,
    FindingWaiver,
    Membership,
    Organization,
    PipelineConfig,
    PipelineJob,
    PipelineRun,
    PipelineStep,
    Project,
    SecurityFinding,
    SecurityPolicy,
    User,
)
from app.db.session import SessionLocal, init_db  # noqa: E402
from app.services.secrets_service import SecretsService  # noqa: E402
from sentinelci_core.pipeline_spec import parse_pipeline_yaml  # noqa: E402

DEMO_EMAIL = "demo@sentinelci.dev"
DEMO_ORG_SLUG = "acme-security"


def _fp(category: str, advisory_id: str, pkg: str, path: str) -> str:
    raw = f"{category}|{advisory_id}|{pkg}|{path}|"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def seed_demo_workspace(db: Session) -> dict[str, Any]:
    """Populate a realistic multi-project demo workspace idempotently."""
    existing_org = db.scalar(
        select(Organization).where(Organization.slug == DEMO_ORG_SLUG)
    )
    if existing_org is not None:
        return {"seeded": False, "organization_id": str(existing_org.id), "email": DEMO_EMAIL}

    now = utc_now()
    user = db.scalar(select(User).where(User.email == DEMO_EMAIL))
    if user is None:
        user = User(email=DEMO_EMAIL, display_name="Demo Maintainer", is_active=True)
        db.add(user)
        db.flush()

    org = Organization(name="Acme Platform Security", slug=DEMO_ORG_SLUG)
    db.add(org)
    db.flush()

    db.add(Membership(organization_id=org.id, user_id=user.id, role="owner"))

    # Project 1: Clean passing Control Plane
    p_clean = Project(
        organization_id=org.id,
        name="SentinelCI Control Plane",
        slug="sentinelci-api",
        repository_full_name="acme-security/sentinelci",
        default_branch="main",
        description="Fail-closed DevSecOps control plane (passing baseline).",
    )
    db.add(p_clean)
    db.flush()
    db.add(
        SecurityPolicy(
            project_id=p_clean.id,
            max_critical=0,
            max_high=0,
            min_coverage_percent=85.0,
        )
    )
    db.add(
        Environment(
            project_id=p_clean.id,
            name="staging",
            branch_pattern="main",
            requires_approval=False,
        )
    )
    db.add(
        Environment(
            project_id=p_clean.id,
            name="production",
            branch_pattern="main",
            requires_approval=True,
        )
    )

    clean_yaml = """version: 1
jobs:
  verify:
    name: Lint & Unit Suite
    image: python:3.11-slim
    steps:
      - name: Flake8 & JS Syntax
        run: python scripts/dev.py lint
      - name: Pytest >=85% Coverage
        run: python scripts/dev.py test
  security:
    name: 5-Layer DevSecOps Scan
    image: aquasec/trivy:0.59
    needs: [verify]
    steps:
      - name: Semgrep SAST + Gitleaks
        run: echo "0 secrets, 0 high SAST"
      - name: Trivy OS + IaC + SBOM
        run: echo "CycloneDX 1.5 SBOM verified"
  deploy:
    name: Deploy Production
    image: alpine/helm:3.16
    needs: [security]
    environment: production
    steps:
      - name: Helm Atomic Rollout
        run: echo "deployed rev 14"
"""
    cfg_clean = PipelineConfig(
        project_id=p_clean.id,
        version=1,
        raw_yaml=clean_yaml,
        parsed_spec=parse_pipeline_yaml(clean_yaml).model_dump(mode="json"),
        is_active=True,
    )
    db.add(cfg_clean)
    db.flush()

    trend_history = [
        (1, "failed", 76, 81.2, False, ["Open critical findings (1) exceed policy limit (0)."]),
        (2, "failed", 88, 84.0, False, ["Coverage 84.0% is below policy minimum 85.0%."]),
        (3, "passed", 96, 86.4, True, []),
        (4, "passed", 100, 89.5, True, []),
    ]
    latest_clean_run = None
    for num, st, score, cov, gate_ok, reasons in trend_history:
        r = PipelineRun(
            project_id=p_clean.id,
            pipeline_config_id=cfg_clean.id,
            run_number=num,
            trigger_event="push",
            branch="main",
            commit_sha=f"9b4e2f{num}",
            actor=DEMO_EMAIL,
            trust_level="trusted",
            status=st,
            security_status=st,
            security_score=score,
            coverage_percent=cov,
            tests_status="passed",
            lint_status="passed",
            gate_passed=gate_ok,
            gate_reasons=reasons,
            evidence_complete=True,
            started_at=now - timedelta(days=5 - num),
            finished_at=now - timedelta(days=5 - num) + timedelta(minutes=2),
        )
        db.add(r)
        latest_clean_run = r
    db.flush()

    assert latest_clean_run is not None
    j_ver = PipelineJob(
        run_id=latest_clean_run.id,
        job_key="verify",
        name="Lint & Unit Suite",
        image="python:3.11-slim",
        depends_on=[],
        status="passed",
    )
    j_sec = PipelineJob(
        run_id=latest_clean_run.id,
        job_key="security",
        name="5-Layer DevSecOps Scan",
        image="aquasec/trivy:0.59",
        depends_on=["verify"],
        status="passed",
    )
    j_dep = PipelineJob(
        run_id=latest_clean_run.id,
        job_key="deploy",
        name="Deploy Production",
        image="alpine/helm:3.16",
        depends_on=["security"],
        environment_name="production",
        status="passed",
    )
    db.add_all([j_ver, j_sec, j_dep])
    db.flush()
    db.add_all(
        [
            PipelineStep(
                job_id=j_ver.id,
                step_index=0,
                name="Pytest >=85% Coverage",
                command="python scripts/dev.py test",
                status="passed",
                exit_code=0,
            ),
            PipelineStep(
                job_id=j_sec.id,
                step_index=0,
                name="Trivy OS + IaC + SBOM",
                command="sentinelci scan --all",
                status="passed",
                exit_code=0,
            ),
            PipelineStep(
                job_id=j_dep.id,
                step_index=0,
                name="Helm Atomic Rollout",
                command="helm upgrade --atomic",
                status="passed",
                exit_code=0,
            ),
        ]
    )

    # Project 2: Blocked Payments API with 5-category findings
    p_blocked = Project(
        organization_id=org.id,
        name="Payments API (Blocked Gate Demo)",
        slug="payments-api",
        repository_full_name="acme-security/payments-api",
        default_branch="main",
        description="Demonstrates fail-closed security gates, secret zero-tolerance, and waivers.",
    )
    db.add(p_blocked)
    db.flush()
    db.add(
        SecurityPolicy(
            project_id=p_blocked.id,
            max_critical=0,
            max_high=0,
            min_coverage_percent=80.0,
        )
    )

    blocked_run = PipelineRun(
        project_id=p_blocked.id,
        run_number=1,
        trigger_event="pull_request",
        branch="feat/webhook-refunds",
        commit_sha="e81d04b",
        actor="alex.rivera@acme-sec.dev",
        trust_level="trusted",
        status="failed",
        security_status="failed",
        security_score=52,
        coverage_percent=81.6,
        tests_status="passed",
        lint_status="passed",
        gate_passed=False,
        gate_reasons=[
            "Detected 1 exposed secret finding(s) (zero-tolerance policy).",
            "Open critical findings (1) exceed policy limit (0).",
            "Open high findings (2) exceed policy limit (0).",
        ],
        evidence_complete=True,
        started_at=now - timedelta(hours=2),
        finished_at=now - timedelta(hours=2) + timedelta(minutes=1),
    )
    db.add(blocked_run)
    db.flush()

    seeded_findings = [
        ("secrets", "Gitleaks", "GITLEAKS-STRIPE-KEY", "critical", "", "config/stripe_test.env", 3,
         "Hardcoded payment gateway API key detected (raw secret scrubbed)"),
        ("sast", "Semgrep", "PYTHON-SQLALCHEMY-SQLI", "high", "", "billing/refunds.py", 84,
         "Unparameterized SQL string interpolation in refund lookup"),
        ("sca", "Trivy", "CVE-2024-37891", "high", "urllib3", "", None,
         "Proxy-Authorization header not stripped on cross-origin redirect"),
        ("container", "Trivy-OS", "CVE-2024-6119", "medium", "openssl", "", None,
         "OpenSSL X.509 name check vulnerability in base image"),
        ("iac", "Trivy-IaC", "AVD-AWS-0086", "medium", "", "infra/payments_bucket.tf", 12,
         "S3 bucket does not block public ACLs"),
    ]
    for cat, scanner, adv, sev, pkg, fpath, lineno, title in seeded_findings:
        db.add(
            SecurityFinding(
                project_id=p_blocked.id,
                run_id=blocked_run.id,
                fingerprint=_fp(cat, adv, pkg, fpath),
                category=cat,
                scanner=scanner,
                advisory_id=adv,
                package_name=pkg,
                installed_version="1.26.4" if pkg == "urllib3" else "",
                fixed_version="2.2.2" if pkg == "urllib3" else "",
                fix_available=bool(pkg),
                file_path=fpath,
                line_number=lineno,
                severity=sev,
                title=title,
                status="open",
            )
        )

    # Seed one example waiver on the clean project
    f_low = SecurityFinding(
        project_id=p_clean.id,
        run_id=latest_clean_run.id,
        fingerprint=_fp("iac", "CKV_DOCKER_2", "", "Dockerfile.worker"),
        category="iac",
        scanner="Trivy-IaC",
        advisory_id="CKV_DOCKER_2",
        file_path="Dockerfile.worker",
        line_number=35,
        severity="low",
        title="Optional HEALTHCHECK instruction recommended for worker daemon",
        status="waived",
    )
    db.add(f_low)
    db.flush()
    db.add(
        FindingWaiver(
            project_id=p_clean.id,
            finding_id=f_low.id,
            fingerprint=f_low.fingerprint,
            approved_by=DEMO_EMAIL,
            reason=(
                "Worker is pull-only with zero listening ports; "
                "liveness tracked via heartbeats."
            ),
            expires_at=now + timedelta(days=45),
        )
    )

    secrets_svc = SecretsService()
    secrets_svc.upsert_secret(
        db=db,
        project=p_clean,
        name="DEPLOY_TOKEN",
        value="demo-encrypted-placeholder-token-not-real",
        actor=DEMO_EMAIL,
    )

    db.commit()
    return {
        "seeded": True,
        "organization_id": str(org.id),
        "clean_project_id": str(p_clean.id),
        "blocked_project_id": str(p_blocked.id),
        "email": DEMO_EMAIL,
    }


def main() -> int:
    init_db()
    with SessionLocal() as db:
        result = seed_demo_workspace(db)
    print(f"SentinelCI Demo Seed: {result}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

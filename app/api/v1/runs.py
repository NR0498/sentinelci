import hashlib
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.base import utc_now
from app.db.models import (
    AuditLog,
    FindingWaiver,
    PipelineRun,
    Project,
    SecurityFinding,
    SecurityPolicy,
)
from app.db.session import get_db
from app.schemas.domain import (
    FindingInput,
    PaginatedResponse,
    PipelineRunCreate,
    PipelineRunRead,
)
from sentinelci_core.gate import normalize_stage_status
from sentinelci_core.scoring import calculate_score, empty_counts

router = APIRouter(tags=["runs"])

TERMINAL_RUN_STATUSES = {"passed", "failed", "cancelled", "timed_out"}


def compute_finding_fingerprint(finding: FindingInput) -> str:
    raw = "|".join(
        [
            finding.category.lower(),
            finding.advisory_id.strip().upper(),
            finding.package_name.strip().lower(),
            finding.file_path.strip(),
            str(finding.line_number or ""),
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def _next_run_number(db: Session, project_id: uuid.UUID) -> int:
    current = db.scalar(
        select(func.max(PipelineRun.run_number)).where(
            PipelineRun.project_id == project_id
        )
    )
    return int(current or 0) + 1


def _active_waived_fingerprints(
    db: Session,
    project_id: uuid.UUID,
    now: datetime,
) -> set[str]:
    rows = db.scalars(
        select(FindingWaiver.fingerprint).where(
            FindingWaiver.project_id == project_id,
            FindingWaiver.revoked_at.is_(None),
            FindingWaiver.expires_at > now,
        )
    ).all()
    return set(rows)


def _evaluate_project_policy(
    policy: SecurityPolicy,
    open_findings: list[SecurityFinding],
    tests_status: str,
    lint_status: str,
    coverage_percent: float,
    evidence_complete: bool,
) -> tuple[bool, str, int, list[str]]:
    reasons: list[str] = []
    if not evidence_complete:
        reasons.append("Required scanner evidence is incomplete.")

    norm_lint = normalize_stage_status(lint_status)
    norm_tests = normalize_stage_status(tests_status)
    if norm_lint != "passed":
        reasons.append(f"Lint stage did not pass (status: {norm_lint}).")
    if norm_tests != "passed":
        reasons.append(f"Test stage did not pass (status: {norm_tests}).")
    if coverage_percent < policy.min_coverage_percent:
        reasons.append(
            f"Coverage {coverage_percent:.1f}% is below policy minimum "
            f"{policy.min_coverage_percent:.1f}%."
        )

    blocking_counts = empty_counts(include_unknown=True)
    for finding in open_findings:
        if not policy.block_on_unfixed and not finding.fix_available:
            continue
        sev = finding.severity if finding.severity in blocking_counts else "unknown"
        blocking_counts[sev] += 1

    if blocking_counts["critical"] > policy.max_critical:
        reasons.append(
            f"Open critical findings ({blocking_counts['critical']}) exceed "
            f"policy limit ({policy.max_critical})."
        )
    if blocking_counts["high"] > policy.max_high:
        reasons.append(
            f"Open high findings ({blocking_counts['high']}) exceed "
            f"policy limit ({policy.max_high})."
        )
    if policy.max_medium is not None and blocking_counts["medium"] > policy.max_medium:
        reasons.append(
            f"Open medium findings ({blocking_counts['medium']}) exceed "
            f"policy limit ({policy.max_medium})."
        )
    if policy.max_low is not None and blocking_counts["low"] > policy.max_low:
        reasons.append(
            f"Open low findings ({blocking_counts['low']}) exceed "
            f"policy limit ({policy.max_low})."
        )
    if policy.block_on_unknown and blocking_counts["unknown"] > 0:
        reasons.append(
            f"Detected {blocking_counts['unknown']} unrated ('unknown') finding(s)."
        )

    gate_passed = len(reasons) == 0
    score = 0 if not evidence_complete else calculate_score(blocking_counts)
    security_status = "passed" if gate_passed else "failed"
    return gate_passed, security_status, score, reasons


@router.post(
    "/projects/{project_id}/runs",
    response_model=PipelineRunRead,
    status_code=status.HTTP_201_CREATED,
)
def create_project_run(
    project_id: uuid.UUID,
    payload: PipelineRunCreate,
    db: Session = Depends(get_db),
) -> PipelineRun:
    project = db.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=404, detail="Project not found.")

    policy = db.scalar(
        select(SecurityPolicy).where(SecurityPolicy.project_id == project_id)
    )
    if policy is None:
        policy = SecurityPolicy(project_id=project_id)
        db.add(policy)
        db.flush()

    now = utc_now()
    run_number = _next_run_number(db, project_id)

    has_evidence_submission = (
        payload.evidence_complete
        or bool(payload.findings)
        or payload.status in {"passed", "failed"}
    )

    run = PipelineRun(
        project_id=project_id,
        run_number=run_number,
        trigger_event=payload.trigger_event.strip(),
        branch=payload.branch.strip(),
        commit_sha=payload.commit_sha.strip(),
        actor=payload.actor.strip(),
        trust_level=payload.trust_level,
        status=payload.status or "queued",
        tests_status=payload.tests_status,
        lint_status=payload.lint_status,
        coverage_percent=payload.coverage_percent,
        evidence_complete=payload.evidence_complete,
        raw_result=payload.raw_result,
    )
    db.add(run)
    db.flush()

    waived_fps = _active_waived_fingerprints(db, project_id, now)
    open_findings: list[SecurityFinding] = []
    for item in payload.findings:
        fp = compute_finding_fingerprint(item)
        finding_status = "waived" if fp in waived_fps else "open"
        finding = SecurityFinding(
            project_id=project_id,
            run_id=run.id,
            fingerprint=fp,
            category=item.category,
            scanner=item.scanner,
            advisory_id=item.advisory_id.strip().upper(),
            aliases=item.aliases,
            package_name=item.package_name,
            installed_version=item.installed_version,
            fixed_version=item.fixed_version,
            fix_available=item.fix_available,
            file_path=item.file_path,
            line_number=item.line_number,
            severity=item.severity,
            cvss_score=item.cvss_score,
            title=item.title,
            url=item.url,
            action=item.action,
            status=finding_status,
        )
        db.add(finding)
        if finding_status == "open":
            open_findings.append(finding)

    if has_evidence_submission:
        gate_passed, security_status, score, reasons = _evaluate_project_policy(
            policy=policy,
            open_findings=open_findings,
            tests_status=payload.tests_status,
            lint_status=payload.lint_status,
            coverage_percent=payload.coverage_percent,
            evidence_complete=payload.evidence_complete,
        )
        run.gate_passed = gate_passed
        run.security_status = security_status
        run.security_score = score
        run.gate_reasons = reasons
        run.status = "passed" if gate_passed else "failed"
        run.tests_status = normalize_stage_status(payload.tests_status)
        run.lint_status = normalize_stage_status(payload.lint_status)
        run.started_at = run.started_at or now
        run.finished_at = now

    db.add(
        AuditLog(
            organization_id=project.organization_id,
            project_id=project.id,
            actor=run.actor,
            action="run.created",
            resource_type="pipeline_run",
            resource_id=str(run.id),
            details={
                "run_number": run.run_number,
                "status": run.status,
                "gate_passed": run.gate_passed,
            },
        )
    )
    db.commit()
    db.refresh(run)
    return run


@router.get(
    "/projects/{project_id}/runs",
    response_model=PaginatedResponse[PipelineRunRead],
)
def list_project_runs(
    project_id: uuid.UUID,
    run_status: str | None = Query(default=None, alias="status"),
    branch: str | None = Query(default=None),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> PaginatedResponse[PipelineRunRead]:
    if db.get(Project, project_id) is None:
        raise HTTPException(status_code=404, detail="Project not found.")

    filters = [PipelineRun.project_id == project_id]
    if run_status:
        filters.append(PipelineRun.status == run_status.strip().lower())
    if branch:
        filters.append(PipelineRun.branch == branch.strip())

    total = (
        db.scalar(select(func.count()).select_from(PipelineRun).where(*filters)) or 0
    )
    rows = list(
        db.scalars(
            select(PipelineRun)
            .where(*filters)
            .order_by(PipelineRun.run_number.desc())
            .limit(limit)
            .offset(offset)
        ).all()
    )
    return PaginatedResponse[PipelineRunRead](
        items=[PipelineRunRead.model_validate(r) for r in rows],
        total=int(total),
        limit=limit,
        offset=offset,
    )


@router.get("/runs/{run_id}", response_model=PipelineRunRead)
def get_run(
    run_id: uuid.UUID,
    db: Session = Depends(get_db),
) -> PipelineRun:
    run = db.get(PipelineRun, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Pipeline run not found.")
    return run


@router.post("/runs/{run_id}/cancel", response_model=PipelineRunRead)
def cancel_run(
    run_id: uuid.UUID,
    db: Session = Depends(get_db),
) -> PipelineRun:
    run = db.get(PipelineRun, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Pipeline run not found.")
    if run.status in TERMINAL_RUN_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot cancel run in terminal state '{run.status}'.",
        )

    run.status = "cancelled"
    run.finished_at = datetime.now(timezone.utc)
    project = db.get(Project, run.project_id)
    db.add(
        AuditLog(
            organization_id=project.organization_id if project else None,
            project_id=run.project_id,
            actor="api",
            action="run.cancelled",
            resource_type="pipeline_run",
            resource_id=str(run.id),
            details={"run_number": run.run_number},
        )
    )
    db.commit()
    db.refresh(run)
    return run


@router.post(
    "/runs/{run_id}/retry",
    response_model=PipelineRunRead,
    status_code=status.HTTP_201_CREATED,
)
def retry_run(
    run_id: uuid.UUID,
    db: Session = Depends(get_db),
) -> PipelineRun:
    original = db.get(PipelineRun, run_id)
    if original is None:
        raise HTTPException(status_code=404, detail="Pipeline run not found.")

    project = db.get(Project, original.project_id)
    new_run = PipelineRun(
        project_id=original.project_id,
        pipeline_config_id=original.pipeline_config_id,
        run_number=_next_run_number(db, original.project_id),
        trigger_event="retry",
        branch=original.branch,
        commit_sha=original.commit_sha,
        actor=original.actor,
        trust_level=original.trust_level,
        status="queued",
        security_status="pending",
        security_score=0,
        coverage_percent=0.0,
        tests_status="pending",
        lint_status="pending",
        gate_passed=False,
        gate_reasons=[],
        evidence_complete=False,
    )
    db.add(new_run)
    db.flush()
    db.add(
        AuditLog(
            organization_id=project.organization_id if project else None,
            project_id=original.project_id,
            actor=original.actor,
            action="run.retried",
            resource_type="pipeline_run",
            resource_id=str(new_run.id),
            details={
                "retried_from_run_id": str(original.id),
                "run_number": new_run.run_number,
            },
        )
    )
    db.commit()
    db.refresh(new_run)
    return new_run

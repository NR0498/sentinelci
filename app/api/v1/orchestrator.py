import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.auth.dependencies import get_current_principal, require_worker_auth
from app.auth.rbac import require_project_role
from app.auth.security import Principal
from app.db.models import (
    AuditLog,
    PipelineConfig,
    PipelineJob,
    PipelineRun,
    SecurityPolicy,
)
from app.db.session import get_db
from app.orchestrator import (
    ApprovalPermissionError,
    EnvironmentPolicyError,
    LeaseOwnershipError,
    PipelineOrchestrator,
    reap_expired_leases,
)
from app.schemas.domain import PipelineRunRead
from app.schemas.orchestrator import (
    LeaseReapRead,
    PipelineConfigCreate,
    PipelineConfigRead,
    PipelineJobRead,
    RunApprovalRequest,
    RunTriggerRequest,
    WorkerClaimRequest,
    WorkerCompleteJobRequest,
    WorkerHeartbeatRequest,
)
from sentinelci_core.pipeline_spec import PipelineSpecError, parse_pipeline_yaml

router = APIRouter(tags=["orchestrator"])


@router.post(
    "/projects/{project_id}/pipeline-configs",
    response_model=PipelineConfigRead,
    status_code=status.HTTP_201_CREATED,
)
def create_pipeline_config(
    project_id: uuid.UUID,
    payload: PipelineConfigCreate,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> PipelineConfig:
    project, _ = require_project_role(db, principal, project_id, min_role="maintainer")

    policy = db.scalar(
        select(SecurityPolicy).where(SecurityPolicy.project_id == project_id)
    )
    mandatory = policy.mandatory_scanners if policy else None

    try:
        spec = parse_pipeline_yaml(
            payload.raw_yaml, org_mandatory_scanners=mandatory
        )
    except PipelineSpecError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc

    current_max = db.scalar(
        select(func.max(PipelineConfig.version)).where(
            PipelineConfig.project_id == project_id
        )
    )
    existing_active = db.scalars(
        select(PipelineConfig).where(
            PipelineConfig.project_id == project_id,
            PipelineConfig.is_active.is_(True),
        )
    ).all()
    for cfg in existing_active:
        cfg.is_active = False

    config = PipelineConfig(
        project_id=project_id,
        version=int(current_max or 0) + 1,
        raw_yaml=payload.raw_yaml,
        parsed_spec=spec.model_dump(mode="json"),
        is_active=True,
    )
    db.add(config)
    db.flush()
    db.add(
        AuditLog(
            organization_id=project.organization_id,
            project_id=project.id,
            actor=principal.email,
            action="pipeline_config.created",
            resource_type="pipeline_config",
            resource_id=str(config.id),
            details={"version": config.version, "jobs": list(spec.jobs.keys())},
        )
    )
    db.commit()
    db.refresh(config)
    return config


@router.get(
    "/projects/{project_id}/pipeline-configs",
    response_model=list[PipelineConfigRead],
)
def list_pipeline_configs(
    project_id: uuid.UUID,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> list[PipelineConfig]:
    require_project_role(db, principal, project_id, min_role="viewer")
    return list(
        db.scalars(
            select(PipelineConfig)
            .where(PipelineConfig.project_id == project_id)
            .order_by(PipelineConfig.version.desc())
        ).all()
    )


@router.post(
    "/projects/{project_id}/runs/trigger",
    response_model=PipelineRunRead,
    status_code=status.HTTP_201_CREATED,
)
def trigger_pipeline_run(
    project_id: uuid.UUID,
    payload: RunTriggerRequest,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> PipelineRun:
    project, _ = require_project_role(db, principal, project_id, min_role="developer")

    if payload.pipeline_config_id is not None:
        config = db.get(PipelineConfig, payload.pipeline_config_id)
        if config is None or config.project_id != project_id:
            raise HTTPException(
                status_code=404, detail="Pipeline config not found for this project."
            )
    else:
        config = db.scalar(
            select(PipelineConfig)
            .where(
                PipelineConfig.project_id == project_id,
                PipelineConfig.is_active.is_(True),
            )
            .order_by(PipelineConfig.version.desc())
        )
        if config is None:
            raise HTTPException(
                status_code=404,
                detail="No active pipeline configuration found for this project.",
            )

    policy = db.scalar(
        select(SecurityPolicy).where(SecurityPolicy.project_id == project_id)
    )
    try:
        spec = parse_pipeline_yaml(
            config.raw_yaml,
            org_mandatory_scanners=policy.mandatory_scanners if policy else None,
        )
    except PipelineSpecError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc

    try:
        return PipelineOrchestrator.schedule_run(
            db=db,
            project=project,
            spec=spec,
            pipeline_config_id=config.id,
            trigger_event=payload.trigger_event,
            branch=payload.branch,
            commit_sha=payload.commit_sha,
            actor=principal.email,
            trust_level=payload.trust_level,
        )
    except EnvironmentPolicyError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)
        ) from exc


@router.get("/runs/{run_id}/jobs", response_model=list[PipelineJobRead])
def list_run_jobs(
    run_id: uuid.UUID,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> list[PipelineJob]:
    run = db.get(PipelineRun, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Pipeline run not found.")
    require_project_role(db, principal, run.project_id, min_role="viewer")
    return list(
        db.scalars(
            select(PipelineJob)
            .options(selectinload(PipelineJob.steps))
            .where(PipelineJob.run_id == run_id)
            .order_by(PipelineJob.created_at.asc(), PipelineJob.attempt.asc())
        ).all()
    )


@router.post("/runs/{run_id}/approve", response_model=list[PipelineJobRead])
def approve_run(
    run_id: uuid.UUID,
    payload: RunApprovalRequest,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> list[PipelineJob]:
    run = db.get(PipelineRun, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Pipeline run not found.")
    # Enforce actual DB RBAC membership role rather than trusting client-supplied role.
    _, member_role = require_project_role(
        db, principal, run.project_id, min_role="maintainer"
    )
    try:
        return PipelineOrchestrator.approve_run(
            db=db,
            run_id=run_id,
            approver=principal.email,
            approver_role=member_role,
            environment_name=payload.environment_name,
        )
    except ApprovalPermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/worker/jobs/claim", response_model=PipelineJobRead | None)
def worker_claim_job(
    payload: WorkerClaimRequest,
    _worker: str = Depends(require_worker_auth),
    db: Session = Depends(get_db),
) -> PipelineJob | None:
    job = PipelineOrchestrator.claim_next_job(
        db=db,
        worker_id=payload.worker_id,
        lease_seconds=payload.lease_seconds,
        max_concurrent_per_project=payload.max_concurrent_per_project,
    )
    if job is None:
        return None
    return db.scalar(
        select(PipelineJob)
        .options(selectinload(PipelineJob.steps))
        .where(PipelineJob.id == job.id)
    )


@router.post("/worker/jobs/{job_id}/heartbeat", response_model=PipelineJobRead)
def worker_heartbeat_job(
    job_id: uuid.UUID,
    payload: WorkerHeartbeatRequest,
    _worker: str = Depends(require_worker_auth),
    db: Session = Depends(get_db),
) -> PipelineJob:
    try:
        return PipelineOrchestrator.heartbeat_job(
            db=db,
            job_id=job_id,
            worker_id=payload.worker_id,
            lease_seconds=payload.lease_seconds,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except LeaseOwnershipError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/worker/jobs/{job_id}/complete", response_model=PipelineJobRead)
def worker_complete_job(
    job_id: uuid.UUID,
    payload: WorkerCompleteJobRequest,
    _worker: str = Depends(require_worker_auth),
    db: Session = Depends(get_db),
) -> PipelineJob:
    try:
        return PipelineOrchestrator.complete_job(
            db=db,
            job_id=job_id,
            worker_id=payload.worker_id,
            outcome=payload.outcome,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except LeaseOwnershipError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/orchestrator/reap-leases", response_model=LeaseReapRead)
def trigger_lease_reaper(
    _worker: str = Depends(require_worker_auth),
    db: Session = Depends(get_db),
) -> LeaseReapRead:
    stats = reap_expired_leases(db)
    return LeaseReapRead(**stats)

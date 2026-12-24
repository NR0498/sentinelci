from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.base import utc_now
from app.db.models import AuditLog, PipelineJob, PipelineRun, Project
from app.orchestrator.scheduler import (
    _clone_steps_for_retry,
    _latest_jobs_by_key,
    _recompute_run_status,
    _skip_downstream_dependents,
)
from app.orchestrator.state_machine import assert_job_transition


def reap_expired_leases(
    db: Session,
    now: datetime | None = None,
) -> dict[str, int]:
    """Find running jobs whose worker leases expired and requeue or fail them."""
    cutoff = now or utc_now()
    expired_jobs = list(
        db.scalars(
            select(PipelineJob).where(
                PipelineJob.status == "running",
                PipelineJob.lease_expires_at.is_not(None),
                PipelineJob.lease_expires_at < cutoff,
            )
        ).all()
    )

    requeued = 0
    failed = 0

    for job in expired_jobs:
        assert_job_transition(job.status, "timed_out")
        job.status = "timed_out"
        job.finished_at = cutoff
        job.lease_expires_at = None

        run = db.get(PipelineRun, job.run_id)
        if run is None:
            continue
        project = db.get(Project, run.project_id)
        latest_by_key = _latest_jobs_by_key(db, run.id)

        if job.attempt <= job.max_retries:
            retry_job = PipelineJob(
                run_id=job.run_id,
                job_key=job.job_key,
                name=job.name,
                image=job.image,
                depends_on=list(job.depends_on or []),
                environment_name=job.environment_name,
                max_retries=job.max_retries,
                timeout_minutes=job.timeout_minutes,
                status="queued",
                attempt=job.attempt + 1,
            )
            db.add(retry_job)
            db.flush()
            _clone_steps_for_retry(db, job, retry_job)
            latest_by_key[retry_job.job_key] = retry_job
            requeued += 1
            resolution = "requeued"
        else:
            _skip_downstream_dependents(latest_by_key, job.job_key)
            failed += 1
            resolution = "failed"

        _recompute_run_status(db, run, latest_by_key, cutoff)
        db.add(
            AuditLog(
                organization_id=project.organization_id if project else None,
                project_id=run.project_id,
                actor="lease-reaper",
                action="job.lease_expired",
                resource_type="pipeline_job",
                resource_id=str(job.id),
                details={
                    "job_key": job.job_key,
                    "attempt": job.attempt,
                    "worker_id": job.worker_id,
                    "resolution": resolution,
                },
            )
        )

    db.commit()
    return {
        "expired_count": len(expired_jobs),
        "requeued_count": requeued,
        "failed_count": failed,
    }

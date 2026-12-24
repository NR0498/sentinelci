import fnmatch
import uuid
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.base import utc_now
from app.observability.metrics import METRICS
from app.db.models import (
    AuditLog,
    Environment,
    PipelineJob,
    PipelineRun,
    PipelineStep,
    Project,
)
from app.orchestrator.state_machine import (
    TERMINAL_RUN_STATES,
    assert_job_transition,
    assert_run_transition,
)
from sentinelci_core.pipeline_spec import PipelineSpec

AUTHORIZED_APPROVER_ROLES = frozenset({"owner", "admin", "maintainer"})


class LeaseOwnershipError(PermissionError):
    """Raised when a worker attempts to heartbeat/complete a job it does not own."""


class EnvironmentPolicyError(ValueError):
    """Raised when a run violates an environment's branch protection policy."""


class ApprovalPermissionError(PermissionError):
    """Raised when an unauthorized role attempts to approve a gated deployment."""


def _next_run_number(db: Session, project_id: uuid.UUID) -> int:
    current = db.scalar(
        select(func.max(PipelineRun.run_number)).where(
            PipelineRun.project_id == project_id
        )
    )
    return int(current or 0) + 1


def _load_project_environments(
    db: Session, project_id: uuid.UUID
) -> dict[str, Environment]:
    envs = db.scalars(
        select(Environment).where(Environment.project_id == project_id)
    ).all()
    return {env.name: env for env in envs}


def _latest_jobs_by_key(db: Session, run_id: uuid.UUID) -> dict[str, PipelineJob]:
    jobs = db.scalars(
        select(PipelineJob)
        .where(PipelineJob.run_id == run_id)
        .order_by(PipelineJob.attempt.asc(), PipelineJob.created_at.asc())
    ).all()
    latest: dict[str, PipelineJob] = {}
    for job in jobs:
        latest[job.job_key] = job
    return latest


def _clone_steps_for_retry(
    db: Session, source_job: PipelineJob, new_job: PipelineJob
) -> None:
    source_steps = db.scalars(
        select(PipelineStep)
        .where(PipelineStep.job_id == source_job.id)
        .order_by(PipelineStep.step_index.asc())
    ).all()
    for step in source_steps:
        db.add(
            PipelineStep(
                job_id=new_job.id,
                step_index=step.step_index,
                name=step.name,
                command=step.command,
                timeout_seconds=step.timeout_seconds,
                status="queued",
            )
        )


def _skip_downstream_dependents(
    latest_by_key: dict[str, PipelineJob],
    failed_key: str,
) -> None:
    changed = True
    blocked = {failed_key}
    while changed:
        changed = False
        for key, job in latest_by_key.items():
            if job.status in {"pending", "awaiting_approval"} and any(
                dep in blocked for dep in (job.depends_on or [])
            ):
                assert_job_transition(job.status, "skipped")
                job.status = "skipped"
                blocked.add(key)
                changed = True


def _recompute_run_status(
    db: Session,
    run: PipelineRun,
    latest_by_key: dict[str, PipelineJob],
    now: datetime,
) -> None:
    if run.status == "cancelled":
        return

    statuses = [job.status for job in latest_by_key.values()]
    if not statuses:
        return

    if all(s == "passed" for s in statuses):
        assert_run_transition(run.status, "passed")
        run.status = "passed"
        run.finished_at = run.finished_at or now
        return

    active_states = {"pending", "queued", "running", "awaiting_approval"}
    if not any(s in active_states for s in statuses):
        target = "timed_out" if "timed_out" in statuses and "failed" not in statuses else "failed"
        assert_run_transition(run.status, target)
        run.status = target
        run.finished_at = run.finished_at or now
        return

    if "running" in statuses:
        if run.status != "running":
            assert_run_transition(run.status, "running")
            run.status = "running"
            run.started_at = run.started_at or now
        return

    if "awaiting_approval" in statuses and "queued" not in statuses:
        if run.status != "awaiting_approval":
            assert_run_transition(run.status, "awaiting_approval")
            run.status = "awaiting_approval"
        return

    if "queued" in statuses and run.status == "awaiting_approval":
        assert_run_transition(run.status, "queued")
        run.status = "queued"


def _unlock_ready_dependents(
    db: Session,
    run: PipelineRun,
    latest_by_key: dict[str, PipelineJob],
) -> list[PipelineJob]:
    envs = _load_project_environments(db, run.project_id)
    unlocked: list[PipelineJob] = []
    for job in latest_by_key.values():
        if job.status != "pending":
            continue
        deps = job.depends_on or []
        if all(
            dep in latest_by_key and latest_by_key[dep].status == "passed"
            for dep in deps
        ):
            env = envs.get(job.environment_name) if job.environment_name else None
            target_status = (
                "awaiting_approval" if env and env.requires_approval else "queued"
            )
            assert_job_transition(job.status, target_status)
            job.status = target_status
            unlocked.append(job)
    return unlocked


class PipelineOrchestrator:
    @staticmethod
    def schedule_run(
        db: Session,
        project: Project,
        spec: PipelineSpec,
        pipeline_config_id: uuid.UUID | None = None,
        trigger_event: str = "manual",
        branch: str | None = None,
        commit_sha: str = "",
        actor: str = "api-user",
        trust_level: str = "trusted",
    ) -> PipelineRun:
        target_branch = (branch or project.default_branch).strip()
        envs = _load_project_environments(db, project.id)

        # Enforce environment branch protection before scheduling any jobs.
        for job_key, job_spec in spec.jobs.items():
            if job_spec.environment and job_spec.environment in envs:
                env = envs[job_spec.environment]
                if not fnmatch.fnmatch(target_branch, env.branch_pattern):
                    raise EnvironmentPolicyError(
                        f"Job '{job_key}' targets environment '{env.name}' "
                        f"restricted to branches matching '{env.branch_pattern}', "
                        f"but run branch is '{target_branch}'."
                    )

        run = PipelineRun(
            project_id=project.id,
            pipeline_config_id=pipeline_config_id,
            run_number=_next_run_number(db, project.id),
            trigger_event=trigger_event.strip(),
            branch=target_branch,
            commit_sha=commit_sha.strip(),
            actor=actor.strip(),
            trust_level=trust_level,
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
        db.add(run)
        db.flush()

        created_jobs: dict[str, PipelineJob] = {}
        for layer in spec.topological_layers():
            for job_key in layer:
                job_spec = spec.jobs[job_key]
                env = (
                    envs.get(job_spec.environment)
                    if job_spec.environment
                    else None
                )
                if job_spec.needs:
                    initial_status = "pending"
                elif env and env.requires_approval:
                    initial_status = "awaiting_approval"
                else:
                    initial_status = "queued"

                job = PipelineJob(
                    run_id=run.id,
                    job_key=job_key,
                    name=job_spec.name,
                    image=job_spec.image,
                    depends_on=list(job_spec.needs),
                    environment_name=job_spec.environment,
                    max_retries=job_spec.retries,
                    timeout_minutes=job_spec.timeout_minutes,
                    status=initial_status,
                    attempt=1,
                )
                db.add(job)
                db.flush()
                created_jobs[job_key] = job

                for idx, step_spec in enumerate(job_spec.steps):
                    db.add(
                        PipelineStep(
                            job_id=job.id,
                            step_index=idx,
                            name=step_spec.name,
                            command=step_spec.run,
                            timeout_seconds=step_spec.timeout_seconds,
                            status="queued",
                        )
                    )

        _recompute_run_status(db, run, created_jobs, utc_now())
        db.add(
            AuditLog(
                organization_id=project.organization_id,
                project_id=project.id,
                actor=actor,
                action="run.scheduled",
                resource_type="pipeline_run",
                resource_id=str(run.id),
                details={
                    "run_number": run.run_number,
                    "branch": target_branch,
                    "jobs": list(created_jobs.keys()),
                },
            )
        )
        db.commit()
        db.refresh(run)
        return run

    @staticmethod
    def claim_next_job(
        db: Session,
        worker_id: str,
        lease_seconds: int = 60,
        max_concurrent_per_project: int = 4,
    ) -> PipelineJob | None:
        now = utc_now()
        stmt = (
            select(PipelineJob, PipelineRun)
            .join(PipelineRun, PipelineJob.run_id == PipelineRun.id)
            .where(PipelineJob.status == "queued")
            .order_by(PipelineJob.created_at.asc(), PipelineJob.id.asc())
        )
        if db.bind is not None and db.bind.dialect.name == "postgresql":
            stmt = stmt.with_for_update(skip_locked=True)

        candidates = db.execute(stmt).all()
        for job, run in candidates:
            if run.status in TERMINAL_RUN_STATES:
                assert_job_transition(job.status, "cancelled")
                job.status = "cancelled"
                continue

            running_for_project = (
                db.scalar(
                    select(func.count(PipelineJob.id))
                    .join(PipelineRun, PipelineJob.run_id == PipelineRun.id)
                    .where(
                        PipelineRun.project_id == run.project_id,
                        PipelineJob.status == "running",
                    )
                )
                or 0
            )
            if int(running_for_project) >= max_concurrent_per_project:
                continue

            assert_job_transition(job.status, "running")
            job.status = "running"
            job.worker_id = worker_id
            job.started_at = now
            job.lease_expires_at = now + timedelta(seconds=lease_seconds)

            if run.status == "queued":
                assert_run_transition(run.status, "running")
                run.status = "running"
                run.started_at = run.started_at or now

            db.commit()
            db.refresh(job)
            return job

        db.commit()
        return None

    @staticmethod
    def heartbeat_job(
        db: Session,
        job_id: uuid.UUID,
        worker_id: str,
        lease_seconds: int = 60,
    ) -> PipelineJob:
        job = db.get(PipelineJob, job_id)
        if job is None:
            raise LookupError("Job not found.")
        if job.status != "running":
            raise LeaseOwnershipError(
                f"Job is not running (current status: '{job.status}')."
            )
        if job.worker_id != worker_id:
            raise LeaseOwnershipError("Worker does not own this job lease.")

        job.lease_expires_at = utc_now() + timedelta(seconds=lease_seconds)
        db.commit()
        db.refresh(job)
        return job

    @staticmethod
    def complete_job(
        db: Session,
        job_id: uuid.UUID,
        worker_id: str,
        outcome: str,
    ) -> PipelineJob:
        if outcome not in {"passed", "failed", "timed_out"}:
            raise ValueError(f"Unsupported terminal job outcome: '{outcome}'.")

        job = db.get(PipelineJob, job_id)
        if job is None:
            raise LookupError("Job not found.")

        # Idempotent duplicate callback handling.
        if job.status == outcome:
            return job

        if job.status != "running":
            raise LeaseOwnershipError(
                f"Cannot complete job in state '{job.status}'."
            )
        if job.worker_id != worker_id:
            raise LeaseOwnershipError("Worker does not own this job lease.")

        now = utc_now()
        assert_job_transition(job.status, outcome)
        job.status = outcome
        job.finished_at = now
        job.lease_expires_at = None

        run = db.get(PipelineRun, job.run_id)
        assert run is not None
        latest_by_key = _latest_jobs_by_key(db, run.id)

        if outcome == "passed":
            _unlock_ready_dependents(db, run, latest_by_key)
        elif job.attempt <= job.max_retries:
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
        else:
            _skip_downstream_dependents(latest_by_key, job.job_key)

        _recompute_run_status(db, run, latest_by_key, now)
        if job.started_at is not None:
            started = job.started_at
            if started.tzinfo is None:
                duration_sec = (now.replace(tzinfo=None) - started).total_seconds()
            else:
                duration_sec = (now - started).total_seconds()
            METRICS.record_job_duration(outcome, max(0.0, duration_sec))
        db.commit()
        db.refresh(job)
        return job

    @staticmethod
    def approve_run(
        db: Session,
        run_id: uuid.UUID,
        approver: str,
        approver_role: str,
        environment_name: str | None = None,
    ) -> list[PipelineJob]:
        if approver_role.strip().lower() not in AUTHORIZED_APPROVER_ROLES:
            raise ApprovalPermissionError(
                f"Role '{approver_role}' is not authorized to approve deployments."
            )

        run = db.get(PipelineRun, run_id)
        if run is None:
            raise LookupError("Pipeline run not found.")

        latest_by_key = _latest_jobs_by_key(db, run.id)
        approved_jobs: list[PipelineJob] = []
        for job in latest_by_key.values():
            if job.status != "awaiting_approval":
                continue
            if environment_name and job.environment_name != environment_name:
                continue
            assert_job_transition(job.status, "queued")
            job.status = "queued"
            approved_jobs.append(job)

        if not approved_jobs:
            raise ValueError("No jobs are currently awaiting approval for this run.")

        _recompute_run_status(db, run, latest_by_key, utc_now())
        project = db.get(Project, run.project_id)
        db.add(
            AuditLog(
                organization_id=project.organization_id if project else None,
                project_id=run.project_id,
                actor=approver,
                action="run.approved",
                resource_type="pipeline_run",
                resource_id=str(run.id),
                details={
                    "role": approver_role,
                    "approved_jobs": [j.job_key for j in approved_jobs],
                },
            )
        )
        db.commit()
        for job in approved_jobs:
            db.refresh(job)
        return approved_jobs

    @staticmethod
    def cancel_run_and_jobs(
        db: Session,
        run_id: uuid.UUID,
        actor: str = "api",
    ) -> PipelineRun:
        run = db.get(PipelineRun, run_id)
        if run is None:
            raise LookupError("Pipeline run not found.")
        if run.status in TERMINAL_RUN_STATES:
            raise ValueError(
                f"Cannot cancel run in terminal state '{run.status}'."
            )

        now = utc_now()
        assert_run_transition(run.status, "cancelled")
        run.status = "cancelled"
        run.finished_at = now

        jobs = db.scalars(
            select(PipelineJob).where(PipelineJob.run_id == run.id)
        ).all()
        for job in jobs:
            if job.status in {"queued", "running", "awaiting_approval"}:
                assert_job_transition(job.status, "cancelled")
                job.status = "cancelled"
                job.finished_at = now
                job.lease_expires_at = None
            elif job.status == "pending":
                assert_job_transition(job.status, "skipped")
                job.status = "skipped"

        project = db.get(Project, run.project_id)
        db.add(
            AuditLog(
                organization_id=project.organization_id if project else None,
                project_id=run.project_id,
                actor=actor,
                action="run.cancelled",
                resource_type="pipeline_run",
                resource_id=str(run.id),
                details={"run_number": run.run_number},
            )
        )
        db.commit()
        db.refresh(run)
        return run

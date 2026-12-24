import logging
import uuid

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.api.v1.artifacts import get_storage_service
from app.api.v1.secrets import get_secrets_service
from app.auth.dependencies import get_current_principal, require_worker_auth
from app.auth.rbac import require_project_role
from app.auth.security import Principal
from app.db.models import PipelineJob, PipelineRun, PipelineStep, Project
from app.db.session import get_db
from app.schemas.orchestrator import StepLogChunkCreate, StepLogRead
from app.services.log_service import StepLogService
from app.services.secrets_service import SecretsService
from app.services.storage_service import AwsServiceError, StorageService

logger = logging.getLogger("sentinelci.api.logs")

router = APIRouter(tags=["logs"])

_log_service = StepLogService()


def get_log_service() -> StepLogService:
    return _log_service


@router.post("/worker/steps/{step_id}/logs")
def ingest_step_log_chunk(
    step_id: uuid.UUID,
    payload: StepLogChunkCreate,
    _worker: str = Depends(require_worker_auth),
    db: Session = Depends(get_db),
    log_service: StepLogService = Depends(get_log_service),
    secrets_svc: SecretsService = Depends(get_secrets_service),
) -> dict:
    step = db.get(PipelineStep, step_id)
    if step is None:
        raise HTTPException(status_code=404, detail="Pipeline step not found.")

    secrets_to_redact: list[str] = []
    job = db.get(PipelineJob, step.job_id)
    if job is not None:
        run = db.get(PipelineRun, job.run_id)
        if run is not None:
            project = db.get(Project, run.project_id)
            if project is not None:
                resolved = secrets_svc.resolve_runtime_secrets(
                    db=db,
                    project=project,
                    trust_level=run.trust_level,
                    environment_name=job.environment_name,
                )
                secrets_to_redact = list(resolved.values())

    return log_service.append_chunk(
        step_id=step.id,
        content=payload.content,
        timestamp=payload.timestamp,
        secrets_to_redact=secrets_to_redact,
    )


@router.post("/worker/steps/{step_id}/finalize")
def finalize_step_logs(
    step_id: uuid.UUID,
    _worker: str = Depends(require_worker_auth),
    db: Session = Depends(get_db),
    storage: StorageService = Depends(get_storage_service),
    log_service: StepLogService = Depends(get_log_service),
) -> dict:
    step = db.get(PipelineStep, step_id)
    if step is None:
        raise HTTPException(status_code=404, detail="Pipeline step not found.")
    try:
        return log_service.finalize_step_logs(
            db=db,
            step=step,
            storage=storage,
            flush_live_buffer=True,
        )
    except AwsServiceError as exc:
        corr_id = uuid.uuid4().hex[:12]
        logger.exception("Step log archive failed [corr_id=%s]", corr_id)
        raise HTTPException(
            status_code=503,
            detail=f"Log storage unavailable (reference: {corr_id}).",
        ) from exc


@router.get("/runs/{run_id}/steps/{step_id}/logs", response_model=StepLogRead)
def get_step_logs(
    run_id: uuid.UUID,
    step_id: uuid.UUID,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    storage: StorageService = Depends(get_storage_service),
    log_service: StepLogService = Depends(get_log_service),
) -> StepLogRead:
    step = db.get(PipelineStep, step_id)
    if step is None:
        raise HTTPException(status_code=404, detail="Pipeline step not found.")
    job = db.get(PipelineJob, step.job_id)
    if job is None or job.run_id != run_id:
        raise HTTPException(
            status_code=404, detail="Step does not belong to this pipeline run."
        )
    run = db.get(PipelineRun, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Pipeline run not found.")
    require_project_role(db, principal, run.project_id, min_role="viewer")

    try:
        text, source = log_service.read_step_log_text(step=step, storage=storage)
    except AwsServiceError as exc:
        corr_id = uuid.uuid4().hex[:12]
        logger.exception("Step log retrieval failed [corr_id=%s]", corr_id)
        raise HTTPException(
            status_code=503,
            detail=f"Log storage unavailable (reference: {corr_id}).",
        ) from exc
    return StepLogRead(
        step_id=step.id,
        source=source,
        content=text,
        log_s3_key=step.log_s3_key,
    )


@router.get("/runs/{run_id}/logs/stream")
def stream_run_logs(
    run_id: uuid.UUID,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    storage: StorageService = Depends(get_storage_service),
    log_service: StepLogService = Depends(get_log_service),
) -> StreamingResponse:
    run = db.get(PipelineRun, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Pipeline run not found.")
    require_project_role(db, principal, run.project_id, min_role="viewer")

    events = list(
        log_service.iter_run_sse_events(db=db, run_id=run_id, storage=storage)
    )
    return StreamingResponse(
        iter(events),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache"},
    )

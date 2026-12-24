import logging
import uuid

from fastapi import APIRouter, Depends, File, HTTPException, Query, Response, UploadFile
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_principal
from app.auth.rbac import require_project_role
from app.auth.security import Principal
from app.db.models import Artifact, PipelineRun
from app.db.session import get_db
from app.schemas.domain import (
    ArtifactDownloadUrlRead,
    ArtifactRead,
    PaginatedResponse,
)
from app.services.storage_service import (
    ArtifactTooLargeError,
    AwsServiceError,
    StorageService,
)

logger = logging.getLogger("sentinelci.api.artifacts")

router = APIRouter(tags=["artifacts"])

_storage_service: StorageService | None = None


def set_storage_service(service: StorageService) -> None:
    global _storage_service
    _storage_service = service


def get_storage_service() -> StorageService:
    global _storage_service
    if _storage_service is None:
        _storage_service = StorageService()
    return _storage_service


@router.post("/projects/{project_id}/artifacts/upload")
def upload_project_artifact(
    project_id: uuid.UUID,
    run_id: uuid.UUID | None = Query(default=None),
    file: UploadFile = File(...),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    storage: StorageService = Depends(get_storage_service),
) -> dict:
    require_project_role(db, principal, project_id, min_role="developer")
    if run_id is not None:
        run = db.get(PipelineRun, run_id)
        if run is None or run.project_id != project_id:
            raise HTTPException(
                status_code=404, detail="Pipeline run not found for this project."
            )
    if not file.filename:
        raise HTTPException(status_code=400, detail="A filename is required.")

    try:
        return storage.upload(
            file.file,
            file.filename,
            file.content_type or "application/octet-stream",
            project_id=project_id,
            run_id=run_id,
            db=db,
        )
    except ArtifactTooLargeError as exc:
        raise HTTPException(status_code=413, detail=str(exc)) from exc
    except AwsServiceError as exc:
        corr_id = uuid.uuid4().hex[:12]
        logger.exception("Artifact upload failed [corr_id=%s]", corr_id)
        raise HTTPException(
            status_code=503,
            detail=f"Artifact storage unavailable (reference: {corr_id}).",
        ) from exc


@router.get(
    "/projects/{project_id}/artifacts",
    response_model=PaginatedResponse[ArtifactRead],
)
def list_project_artifacts(
    project_id: uuid.UUID,
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    storage: StorageService = Depends(get_storage_service),
) -> PaginatedResponse[ArtifactRead]:
    require_project_role(db, principal, project_id, min_role="viewer")

    rows, total = storage.list_artifacts_from_db(
        db=db,
        project_id=project_id,
        limit=limit,
        offset=offset,
    )
    return PaginatedResponse[ArtifactRead](
        items=[ArtifactRead.model_validate(r) for r in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/artifacts/{artifact_id}/download-url",
    response_model=ArtifactDownloadUrlRead,
)
def get_artifact_download_url(
    artifact_id: uuid.UUID,
    expires_in: int = Query(default=60, ge=10, le=300),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    storage: StorageService = Depends(get_storage_service),
) -> ArtifactDownloadUrlRead:
    artifact = db.get(Artifact, artifact_id)
    if artifact is None:
        raise HTTPException(status_code=404, detail="Artifact not found.")
    if artifact.project_id is not None:
        require_project_role(db, principal, artifact.project_id, min_role="viewer")

    if storage.backend == "local":
        url = f"/api/v1/artifacts/{artifact.id}/content"
    else:
        try:
            url = storage.generate_download_url(
                artifact.object_key, expires_in=expires_in
            )
        except AwsServiceError as exc:
            corr_id = uuid.uuid4().hex[:12]
            logger.exception("Presigned URL generation failed [corr_id=%s]", corr_id)
            raise HTTPException(
                status_code=503,
                detail=f"Artifact storage unavailable (reference: {corr_id}).",
            ) from exc

    return ArtifactDownloadUrlRead(
        artifact_id=artifact.id,
        download_url=url,
        expires_in_seconds=expires_in,
        sha256=artifact.sha256,
    )


@router.get("/artifacts/{artifact_id}/content")
def download_local_artifact_content(
    artifact_id: uuid.UUID,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    storage: StorageService = Depends(get_storage_service),
) -> Response:
    artifact = db.get(Artifact, artifact_id)
    if artifact is None:
        raise HTTPException(status_code=404, detail="Artifact not found.")
    if artifact.project_id is not None:
        require_project_role(db, principal, artifact.project_id, min_role="viewer")
    try:
        data = storage.read_local_object(artifact.object_key)
    except AwsServiceError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return Response(
        content=data,
        media_type=artifact.content_type or "application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{artifact.filename}"',
            "X-Artifact-SHA256": artifact.sha256,
        },
    )

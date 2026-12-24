import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_principal
from app.auth.rbac import require_project_role
from app.auth.security import Principal
from app.db.models import AuditLog, Secret
from app.db.session import get_db
from app.services.secrets_service import SecretsService

router = APIRouter(prefix="/projects/{project_id}/secrets", tags=["secrets"])

_secrets_service: SecretsService | None = None


def get_secrets_service() -> SecretsService:
    global _secrets_service
    if _secrets_service is None:
        _secrets_service = SecretsService()
    return _secrets_service


class SecretUpsertRequest(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    value: str = Field(min_length=1, max_length=16384)
    environment_id: uuid.UUID | None = None


class SecretMetadataRead(BaseModel):
    """Write-only contract: encrypted values are never returned via API."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    project_id: uuid.UUID
    environment_id: uuid.UUID | None
    name: str
    kms_key_id: str
    created_by: str
    rotated_at: datetime | None
    created_at: datetime
    updated_at: datetime


@router.post(
    "",
    response_model=SecretMetadataRead,
    status_code=status.HTTP_201_CREATED,
)
def upsert_project_secret(
    project_id: uuid.UUID,
    payload: SecretUpsertRequest,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    secrets_svc: SecretsService = Depends(get_secrets_service),
) -> Secret:
    project, _ = require_project_role(db, principal, project_id, min_role="maintainer")
    try:
        return secrets_svc.upsert_secret(
            db=db,
            project=project,
            name=payload.name,
            value=payload.value,
            actor=principal.email,
            environment_id=payload.environment_id,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("", response_model=list[SecretMetadataRead])
def list_project_secrets(
    project_id: uuid.UUID,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> list[Secret]:
    require_project_role(db, principal, project_id, min_role="developer")
    return list(
        db.scalars(
            select(Secret)
            .where(Secret.project_id == project_id)
            .order_by(Secret.name.asc())
        ).all()
    )


@router.delete("/{secret_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_project_secret(
    project_id: uuid.UUID,
    secret_id: uuid.UUID,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> Response:
    project, _ = require_project_role(db, principal, project_id, min_role="admin")
    row = db.get(Secret, secret_id)
    if row is None or row.project_id != project_id:
        raise HTTPException(status_code=404, detail="Secret not found.")
    secret_name = row.name
    db.delete(row)
    db.add(
        AuditLog(
            organization_id=project.organization_id,
            project_id=project.id,
            actor=principal.email,
            action="secret.deleted",
            resource_type="secret",
            resource_id=str(secret_id),
            details={"name": secret_name},
        )
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)

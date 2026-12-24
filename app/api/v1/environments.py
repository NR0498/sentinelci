import uuid

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_principal
from app.auth.rbac import require_project_role
from app.auth.security import Principal
from app.db.models import AuditLog, Environment
from app.db.session import get_db
from app.schemas.orchestrator import EnvironmentCreate, EnvironmentRead

router = APIRouter(
    prefix="/projects/{project_id}/environments", tags=["environments"]
)


@router.post(
    "",
    response_model=EnvironmentRead,
    status_code=status.HTTP_201_CREATED,
)
def create_environment(
    project_id: uuid.UUID,
    payload: EnvironmentCreate,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> Environment:
    project, _ = require_project_role(db, principal, project_id, min_role="admin")

    env = Environment(
        project_id=project_id,
        name=payload.name.strip().lower(),
        branch_pattern=payload.branch_pattern.strip(),
        requires_approval=payload.requires_approval,
    )
    db.add(env)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Environment '{env.name}' already exists for this project.",
        ) from exc

    db.add(
        AuditLog(
            organization_id=project.organization_id,
            project_id=project.id,
            actor=principal.email,
            action="environment.created",
            resource_type="environment",
            resource_id=str(env.id),
            details={
                "name": env.name,
                "branch_pattern": env.branch_pattern,
                "requires_approval": env.requires_approval,
            },
        )
    )
    db.commit()
    db.refresh(env)
    return env


@router.get("", response_model=list[EnvironmentRead])
def list_environments(
    project_id: uuid.UUID,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> list[Environment]:
    require_project_role(db, principal, project_id, min_role="viewer")
    return list(
        db.scalars(
            select(Environment)
            .where(Environment.project_id == project_id)
            .order_by(Environment.name.asc())
        ).all()
    )


@router.delete("/{environment_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_environment(
    project_id: uuid.UUID,
    environment_id: uuid.UUID,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> Response:
    require_project_role(db, principal, project_id, min_role="admin")
    env = db.get(Environment, environment_id)
    if env is None or env.project_id != project_id:
        raise HTTPException(status_code=404, detail="Environment not found.")
    db.delete(env)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)

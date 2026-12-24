import uuid

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import AuditLog, Project, SecurityPolicy
from app.db.session import get_db
from app.schemas.domain import SecurityPolicyRead, SecurityPolicyUpdate

router = APIRouter(prefix="/projects/{project_id}/policy", tags=["policies"])


@router.get("", response_model=SecurityPolicyRead)
def get_project_policy(
    project_id: uuid.UUID,
    db: Session = Depends(get_db),
) -> SecurityPolicy:
    project = db.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=404, detail="Project not found.")

    policy = db.scalar(
        select(SecurityPolicy).where(SecurityPolicy.project_id == project_id)
    )
    if policy is None:
        policy = SecurityPolicy(project_id=project_id)
        db.add(policy)
        db.commit()
        db.refresh(policy)
    return policy


@router.put("", response_model=SecurityPolicyRead)
def update_project_policy(
    project_id: uuid.UUID,
    payload: SecurityPolicyUpdate,
    db: Session = Depends(get_db),
) -> SecurityPolicy:
    project = db.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=404, detail="Project not found.")

    policy = db.scalar(
        select(SecurityPolicy).where(SecurityPolicy.project_id == project_id)
    )
    if policy is None:
        policy = SecurityPolicy(project_id=project_id)
        db.add(policy)

    for key, value in payload.model_dump().items():
        setattr(policy, key, value)

    db.add(
        AuditLog(
            organization_id=project.organization_id,
            project_id=project.id,
            actor="api",
            action="policy.updated",
            resource_type="security_policy",
            resource_id=str(project.id),
            details=payload.model_dump(),
        )
    )
    db.commit()
    db.refresh(policy)
    return policy

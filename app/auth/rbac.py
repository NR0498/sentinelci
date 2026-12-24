import uuid

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.security import Principal
from app.db.models import Membership, Organization, Project

ROLE_RANK: dict[str, int] = {
    "viewer": 10,
    "developer": 20,
    "maintainer": 30,
    "admin": 40,
    "owner": 50,
}


def require_scope(principal: Principal, scope: str) -> None:
    if scope in principal.scopes or "admin" in principal.scopes:
        return
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=f"Token lacks required scope '{scope}'.",
    )


def _check_token_org_scope(principal: Principal, org_id: uuid.UUID) -> None:
    if principal.token_org_id is not None and principal.token_org_id != org_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="API token is not authorized for this organization.",
        )


def require_org_role(
    db: Session,
    principal: Principal,
    org_id: uuid.UUID,
    min_role: str = "viewer",
) -> tuple[Organization, str]:
    _check_token_org_scope(principal, org_id)

    org = db.get(Organization, org_id)
    if org is None:
        raise HTTPException(status_code=404, detail="Organization not found.")

    membership = db.scalar(
        select(Membership).where(
            Membership.organization_id == org_id,
            Membership.user_id == principal.user_id,
        )
    )
    if membership is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied to this organization.",
        )

    if ROLE_RANK.get(membership.role, 0) < ROLE_RANK.get(min_role, 999):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Role '{membership.role}' lacks required permission '{min_role}'."
            ),
        )
    return org, membership.role


def require_project_role(
    db: Session,
    principal: Principal,
    project_id: uuid.UUID,
    min_role: str = "viewer",
) -> tuple[Project, str]:
    project = db.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=404, detail="Project not found.")

    _, role = require_org_role(db, principal, project.organization_id, min_role=min_role)
    return project, role

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_principal
from app.auth.rbac import require_org_role
from app.auth.security import Principal
from app.db.models import AuditLog, Membership, Organization
from app.db.session import get_db
from app.schemas.domain import (
    OrganizationCreate,
    OrganizationRead,
    PaginatedResponse,
)
from app.services.retention_service import offboard_organization

router = APIRouter(prefix="/organizations", tags=["organizations"])


@router.post(
    "",
    response_model=OrganizationRead,
    status_code=status.HTTP_201_CREATED,
)
def create_organization(
    payload: OrganizationCreate,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> Organization:
    org = Organization(name=payload.name.strip(), slug=payload.slug)
    db.add(org)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Organization slug '{payload.slug}' already exists.",
        ) from exc

    db.add(
        Membership(
            organization_id=org.id,
            user_id=principal.user_id,
            role="owner",
        )
    )
    db.add(
        AuditLog(
            organization_id=org.id,
            actor=principal.email,
            action="organization.created",
            resource_type="organization",
            resource_id=str(org.id),
            details={"slug": org.slug, "name": org.name},
        )
    )
    db.commit()
    db.refresh(org)
    return org


@router.get("", response_model=PaginatedResponse[OrganizationRead])
def list_organizations(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> PaginatedResponse[OrganizationRead]:
    member_org_ids = select(Membership.organization_id).where(
        Membership.user_id == principal.user_id
    )
    filters = [Organization.id.in_(member_org_ids)]
    if principal.token_org_id is not None:
        filters.append(Organization.id == principal.token_org_id)

    total = (
        db.scalar(
            select(func.count()).select_from(Organization).where(*filters)
        )
        or 0
    )
    rows = list(
        db.scalars(
            select(Organization)
            .where(*filters)
            .order_by(Organization.created_at.desc(), Organization.id.desc())
            .limit(limit)
            .offset(offset)
        ).all()
    )
    return PaginatedResponse[OrganizationRead](
        items=[OrganizationRead.model_validate(r) for r in rows],
        total=int(total),
        limit=limit,
        offset=offset,
    )


@router.get("/{organization_id}", response_model=OrganizationRead)
def get_organization(
    organization_id: uuid.UUID,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> Organization:
    org, _ = require_org_role(db, principal, organization_id, min_role="viewer")
    return org


@router.delete("/{organization_id}")
def delete_organization(
    organization_id: uuid.UUID,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> dict[str, int | str]:
    require_org_role(db, principal, organization_id, min_role="owner")
    try:
        return offboard_organization(
            db=db,
            organization_id=organization_id,
            actor=principal.email,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db.models import AuditLog, Organization
from app.db.session import get_db
from app.schemas.domain import (
    OrganizationCreate,
    OrganizationRead,
    PaginatedResponse,
)

router = APIRouter(prefix="/organizations", tags=["organizations"])


@router.post(
    "",
    response_model=OrganizationRead,
    status_code=status.HTTP_201_CREATED,
)
def create_organization(
    payload: OrganizationCreate,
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
        AuditLog(
            organization_id=org.id,
            actor="api",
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
    db: Session = Depends(get_db),
) -> PaginatedResponse[OrganizationRead]:
    total = db.scalar(select(func.count()).select_from(Organization)) or 0
    rows = list(
        db.scalars(
            select(Organization)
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
    db: Session = Depends(get_db),
) -> Organization:
    org = db.get(Organization, organization_id)
    if org is None:
        raise HTTPException(status_code=404, detail="Organization not found.")
    return org

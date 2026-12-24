import uuid
from datetime import timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_principal
from app.auth.rbac import require_project_role
from app.auth.security import Principal
from app.db.base import utc_now
from app.db.models import AuditLog, FindingWaiver, SecurityFinding
from app.db.session import get_db
from app.schemas.domain import (
    FindingRead,
    PaginatedResponse,
    WaiverCreate,
    WaiverRead,
)

router = APIRouter(tags=["findings"])

MAX_WAIVER_DAYS = 90


@router.get(
    "/projects/{project_id}/findings",
    response_model=PaginatedResponse[FindingRead],
)
def list_project_findings(
    project_id: uuid.UUID,
    severity: str | None = Query(default=None),
    finding_status: str | None = Query(default=None, alias="status"),
    category: str | None = Query(default=None),
    scanner: str | None = Query(default=None),
    run_id: uuid.UUID | None = Query(default=None),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> PaginatedResponse[FindingRead]:
    require_project_role(db, principal, project_id, min_role="viewer")

    filters = [SecurityFinding.project_id == project_id]
    if severity:
        filters.append(SecurityFinding.severity == severity.strip().lower())
    if finding_status:
        filters.append(SecurityFinding.status == finding_status.strip().lower())
    if category:
        filters.append(SecurityFinding.category == category.strip().lower())
    if scanner:
        filters.append(SecurityFinding.scanner == scanner.strip())
    if run_id is not None:
        filters.append(SecurityFinding.run_id == run_id)

    total = (
        db.scalar(
            select(func.count()).select_from(SecurityFinding).where(*filters)
        )
        or 0
    )
    rows = list(
        db.scalars(
            select(SecurityFinding)
            .where(*filters)
            .order_by(SecurityFinding.created_at.desc(), SecurityFinding.id.desc())
            .limit(limit)
            .offset(offset)
        ).all()
    )
    return PaginatedResponse[FindingRead](
        items=[FindingRead.model_validate(r) for r in rows],
        total=int(total),
        limit=limit,
        offset=offset,
    )


@router.get("/findings/{finding_id}", response_model=FindingRead)
def get_finding(
    finding_id: uuid.UUID,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> SecurityFinding:
    finding = db.get(SecurityFinding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Security finding not found.")
    require_project_role(db, principal, finding.project_id, min_role="viewer")
    return finding


@router.post(
    "/findings/{finding_id}/waivers",
    response_model=WaiverRead,
    status_code=status.HTTP_201_CREATED,
)
def create_finding_waiver(
    finding_id: uuid.UUID,
    payload: WaiverCreate,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> FindingWaiver:
    finding = db.get(SecurityFinding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Security finding not found.")
    project, _ = require_project_role(
        db, principal, finding.project_id, min_role="maintainer"
    )

    now = utc_now()
    expires_at = payload.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    else:
        expires_at = expires_at.astimezone(timezone.utc)

    if expires_at <= now:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Waiver expires_at must be strictly in the future.",
        )
    if expires_at > now + timedelta(days=MAX_WAIVER_DAYS):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Waiver duration cannot exceed {MAX_WAIVER_DAYS} days.",
        )

    waiver = FindingWaiver(
        project_id=finding.project_id,
        finding_id=finding.id,
        fingerprint=finding.fingerprint,
        approved_by=principal.email,
        reason=payload.reason.strip(),
        expires_at=expires_at,
    )
    finding.status = "waived"
    db.add(waiver)
    db.flush()

    db.add(
        AuditLog(
            organization_id=project.organization_id,
            project_id=finding.project_id,
            actor=principal.email,
            action="finding.waived",
            resource_type="finding_waiver",
            resource_id=str(waiver.id),
            details={
                "finding_id": str(finding.id),
                "advisory_id": finding.advisory_id,
                "fingerprint": finding.fingerprint,
                "reason": waiver.reason,
                "expires_at": waiver.expires_at.isoformat(),
            },
        )
    )
    db.commit()
    db.refresh(waiver)
    return waiver


@router.get(
    "/projects/{project_id}/waivers",
    response_model=PaginatedResponse[WaiverRead],
)
def list_project_waivers(
    project_id: uuid.UUID,
    active_only: bool = Query(default=False),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> PaginatedResponse[WaiverRead]:
    require_project_role(db, principal, project_id, min_role="viewer")

    filters = [FindingWaiver.project_id == project_id]
    if active_only:
        filters.append(FindingWaiver.revoked_at.is_(None))
        filters.append(FindingWaiver.expires_at > utc_now())

    total = (
        db.scalar(
            select(func.count()).select_from(FindingWaiver).where(*filters)
        )
        or 0
    )
    rows = list(
        db.scalars(
            select(FindingWaiver)
            .where(*filters)
            .order_by(FindingWaiver.created_at.desc(), FindingWaiver.id.desc())
            .limit(limit)
            .offset(offset)
        ).all()
    )
    return PaginatedResponse[WaiverRead](
        items=[WaiverRead.model_validate(r) for r in rows],
        total=int(total),
        limit=limit,
        offset=offset,
    )


@router.post("/waivers/{waiver_id}/revoke", response_model=WaiverRead)
def revoke_waiver(
    waiver_id: uuid.UUID,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> FindingWaiver:
    waiver = db.get(FindingWaiver, waiver_id)
    if waiver is None:
        raise HTTPException(status_code=404, detail="Waiver not found.")
    project, _ = require_project_role(
        db, principal, waiver.project_id, min_role="maintainer"
    )
    if waiver.revoked_at is None:
        waiver.revoked_at = utc_now()
        if waiver.finding_id is not None:
            finding = db.get(SecurityFinding, waiver.finding_id)
            if finding is not None and finding.status == "waived":
                finding.status = "open"
        db.add(
            AuditLog(
                organization_id=project.organization_id,
                project_id=project.id,
                actor=principal.email,
                action="finding.waiver_revoked",
                resource_type="finding_waiver",
                resource_id=str(waiver.id),
                details={"fingerprint": waiver.fingerprint},
            )
        )
        db.commit()
        db.refresh(waiver)
    return waiver

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_principal
from app.auth.rbac import require_org_role, require_project_role
from app.auth.security import Principal
from app.db.models import (
    AuditLog,
    Membership,
    PipelineRun,
    Project,
    SecurityFinding,
    SecurityPolicy,
)
from app.db.session import get_db
from app.schemas.domain import (
    PaginatedResponse,
    ProjectCreate,
    ProjectRead,
    ProjectTrendsRead,
    ProjectUpdate,
    TrendPoint,
)

router = APIRouter(prefix="/projects", tags=["projects"])


@router.post(
    "",
    response_model=ProjectRead,
    status_code=status.HTTP_201_CREATED,
)
def create_project(
    payload: ProjectCreate,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> Project:
    require_org_role(db, principal, payload.organization_id, min_role="admin")

    project = Project(
        organization_id=payload.organization_id,
        name=payload.name.strip(),
        slug=payload.slug,
        repository_full_name=payload.repository_full_name.strip(),
        default_branch=payload.default_branch.strip(),
        description=payload.description.strip(),
    )
    db.add(project)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Project slug '{payload.slug}' already exists in this organization."
            ),
        ) from exc

    db.add(SecurityPolicy(project_id=project.id))
    db.add(
        AuditLog(
            organization_id=project.organization_id,
            project_id=project.id,
            actor=principal.email,
            action="project.created",
            resource_type="project",
            resource_id=str(project.id),
            details={
                "slug": project.slug,
                "repository_full_name": project.repository_full_name,
            },
        )
    )
    db.commit()
    db.refresh(project)
    return project


@router.get("", response_model=PaginatedResponse[ProjectRead])
def list_projects(
    organization_id: uuid.UUID | None = Query(default=None),
    is_active: bool | None = Query(default=None),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> PaginatedResponse[ProjectRead]:
    filters = []
    if organization_id is not None:
        require_org_role(db, principal, organization_id, min_role="viewer")
        filters.append(Project.organization_id == organization_id)
    else:
        member_org_ids = select(Membership.organization_id).where(
            Membership.user_id == principal.user_id
        )
        filters.append(Project.organization_id.in_(member_org_ids))
        if principal.token_org_id is not None:
            filters.append(Project.organization_id == principal.token_org_id)

    if is_active is not None:
        filters.append(Project.is_active == is_active)

    total = (
        db.scalar(select(func.count()).select_from(Project).where(*filters)) or 0
    )
    rows = list(
        db.scalars(
            select(Project)
            .where(*filters)
            .order_by(Project.created_at.desc(), Project.id.desc())
            .limit(limit)
            .offset(offset)
        ).all()
    )
    return PaginatedResponse[ProjectRead](
        items=[ProjectRead.model_validate(r) for r in rows],
        total=int(total),
        limit=limit,
        offset=offset,
    )


@router.get("/{project_id}", response_model=ProjectRead)
def get_project(
    project_id: uuid.UUID,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> Project:
    project, _ = require_project_role(db, principal, project_id, min_role="viewer")
    return project


@router.patch("/{project_id}", response_model=ProjectRead)
def update_project(
    project_id: uuid.UUID,
    payload: ProjectUpdate,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> Project:
    project, _ = require_project_role(db, principal, project_id, min_role="maintainer")

    changes = payload.model_dump(exclude_unset=True)
    for field_name, value in changes.items():
        if isinstance(value, str):
            value = value.strip()
        setattr(project, field_name, value)

    db.add(
        AuditLog(
            organization_id=project.organization_id,
            project_id=project.id,
            actor=principal.email,
            action="project.updated",
            resource_type="project",
            resource_id=str(project.id),
            details={"fields": sorted(changes.keys())},
        )
    )
    db.commit()
    db.refresh(project)
    return project


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_project(
    project_id: uuid.UUID,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> Response:
    project, _ = require_project_role(db, principal, project_id, min_role="admin")

    org_id = project.organization_id
    slug = project.slug
    db.delete(project)
    db.add(
        AuditLog(
            organization_id=org_id,
            project_id=None,
            actor=principal.email,
            action="project.deleted",
            resource_type="project",
            resource_id=str(project_id),
            details={"slug": slug},
        )
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/{project_id}/trends", response_model=ProjectTrendsRead)
def get_project_trends(
    project_id: uuid.UUID,
    limit: int = Query(default=20, ge=1, le=100),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> ProjectTrendsRead:
    require_project_role(db, principal, project_id, min_role="viewer")

    recent_runs = list(
        db.scalars(
            select(PipelineRun)
            .where(PipelineRun.project_id == project_id)
            .order_by(PipelineRun.run_number.desc())
            .limit(limit)
        ).all()
    )
    recent_runs.reverse()

    run_ids = [r.id for r in recent_runs]
    severity_map: dict[uuid.UUID, dict[str, int]] = {
        rid: {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for rid in run_ids
    }
    if run_ids:
        rows = db.execute(
            select(
                SecurityFinding.run_id,
                SecurityFinding.severity,
                func.count(SecurityFinding.id),
            )
            .where(
                SecurityFinding.run_id.in_(run_ids),
                SecurityFinding.status == "open",
            )
            .group_by(SecurityFinding.run_id, SecurityFinding.severity)
        ).all()
        for run_id, severity, count in rows:
            if severity in severity_map[run_id]:
                severity_map[run_id][severity] = int(count)

    points = [
        TrendPoint(
            run_id=run.id,
            run_number=run.run_number,
            created_at=run.created_at,
            status=run.status,
            score=run.security_score,
            coverage=run.coverage_percent,
            critical=severity_map[run.id]["critical"],
            high=severity_map[run.id]["high"],
            medium=severity_map[run.id]["medium"],
            low=severity_map[run.id]["low"],
        )
        for run in recent_runs
    ]
    return ProjectTrendsRead(project_id=project_id, points=points)

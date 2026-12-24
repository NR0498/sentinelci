import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_principal
from app.auth.rbac import require_org_role
from app.auth.security import Principal
from app.db.models import AuditLog, GitInstallation, Project, SecurityPolicy
from app.db.session import get_db
from app.integrations.git.base import GitProviderError
from app.integrations.git.github import GitHubAppProvider
from app.schemas.domain import ProjectRead

router = APIRouter(tags=["integrations"])

_github_provider: GitHubAppProvider | None = None


def set_github_provider(provider: GitHubAppProvider) -> None:
    global _github_provider
    _github_provider = provider


def get_github_provider() -> GitHubAppProvider:
    global _github_provider
    if _github_provider is None:
        _github_provider = GitHubAppProvider()
    return _github_provider


class GitInstallationCreate(BaseModel):
    external_installation_id: str = Field(min_length=1, max_length=64)
    account_login: str = Field(min_length=1, max_length=120)


class GitInstallationRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    organization_id: uuid.UUID
    provider: str
    external_installation_id: str
    account_login: str
    status: str
    created_at: datetime
    updated_at: datetime


class RepoImportRequest(BaseModel):
    organization_id: uuid.UUID
    installation_id: uuid.UUID
    repository_full_name: str = Field(min_length=3, max_length=255)
    name: str = Field(min_length=1, max_length=120)
    slug: str = Field(min_length=1, max_length=64)
    default_branch: str = Field(default="main", min_length=1, max_length=120)


@router.post(
    "/organizations/{organization_id}/integrations/github/installations",
    response_model=GitInstallationRead,
    status_code=status.HTTP_201_CREATED,
)
def register_github_installation(
    organization_id: uuid.UUID,
    payload: GitInstallationCreate,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> GitInstallation:
    require_org_role(db, principal, organization_id, min_role="admin")
    inst = GitInstallation(
        organization_id=organization_id,
        provider="github",
        external_installation_id=payload.external_installation_id.strip(),
        account_login=payload.account_login.strip(),
        status="active",
    )
    db.add(inst)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="This GitHub App installation is already registered.",
        ) from exc

    db.add(
        AuditLog(
            organization_id=organization_id,
            actor=principal.email,
            action="git_installation.registered",
            resource_type="git_installation",
            resource_id=str(inst.id),
            details={"external_installation_id": inst.external_installation_id},
        )
    )
    db.commit()
    db.refresh(inst)
    return inst


@router.get(
    "/organizations/{organization_id}/integrations/github/installations",
    response_model=list[GitInstallationRead],
)
def list_github_installations(
    organization_id: uuid.UUID,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> list[GitInstallation]:
    require_org_role(db, principal, organization_id, min_role="viewer")
    return list(
        db.scalars(
            select(GitInstallation)
            .where(GitInstallation.organization_id == organization_id)
            .order_by(GitInstallation.created_at.desc())
        ).all()
    )


@router.get("/integrations/github/installations/{installation_id}/repos")
def discover_installation_repos(
    installation_id: uuid.UUID,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    provider: GitHubAppProvider = Depends(get_github_provider),
) -> dict:
    inst = db.get(GitInstallation, installation_id)
    if inst is None:
        raise HTTPException(status_code=404, detail="GitHub installation not found.")
    require_org_role(db, principal, inst.organization_id, min_role="developer")
    try:
        repos = provider.list_installation_repositories(inst.external_installation_id)
    except GitProviderError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    return {
        "installation_id": str(inst.id),
        "repositories": [
            {
                "external_id": r.external_id,
                "full_name": r.full_name,
                "name": r.name,
                "default_branch": r.default_branch,
                "private": r.private,
                "html_url": r.html_url,
            }
            for r in repos
        ],
    }


@router.post(
    "/projects/import",
    response_model=ProjectRead,
    status_code=status.HTTP_201_CREATED,
)
def import_github_repository(
    payload: RepoImportRequest,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> Project:
    require_org_role(db, principal, payload.organization_id, min_role="admin")
    inst = db.get(GitInstallation, payload.installation_id)
    if inst is None or inst.organization_id != payload.organization_id:
        raise HTTPException(
            status_code=404, detail="GitHub installation not found in organization."
        )

    project = Project(
        organization_id=payload.organization_id,
        git_installation_id=inst.id,
        name=payload.name.strip(),
        slug=payload.slug.strip().lower(),
        repository_full_name=payload.repository_full_name.strip(),
        default_branch=payload.default_branch.strip(),
    )
    db.add(project)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail=f"Project slug '{payload.slug}' already exists in this organization.",
        ) from exc

    db.add(SecurityPolicy(project_id=project.id))
    db.add(
        AuditLog(
            organization_id=project.organization_id,
            project_id=project.id,
            actor=principal.email,
            action="project.imported",
            resource_type="project",
            resource_id=str(project.id),
            details={"repository_full_name": project.repository_full_name},
        )
    )
    db.commit()
    db.refresh(project)
    return project

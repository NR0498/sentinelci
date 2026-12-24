from fastapi import APIRouter

from app.api.v1 import (
    artifacts,
    findings,
    organizations,
    policies,
    projects,
    runs,
)

api_v1_router = APIRouter(prefix="/api/v1")
api_v1_router.include_router(organizations.router)
api_v1_router.include_router(projects.router)
api_v1_router.include_router(policies.router)
api_v1_router.include_router(runs.router)
api_v1_router.include_router(findings.router)
api_v1_router.include_router(artifacts.router)

__all__ = ["api_v1_router"]

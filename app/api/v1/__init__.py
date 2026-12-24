from fastapi import APIRouter

from app.api.v1 import (
    artifacts,
    auth,
    cache,
    environments,
    findings,
    integrations,
    logs,
    notifications,
    orchestrator,
    organizations,
    policies,
    projects,
    runs,
    secrets,
    webhooks,
)

api_v1_router = APIRouter(prefix="/api/v1")
api_v1_router.include_router(auth.router)
api_v1_router.include_router(organizations.router)
api_v1_router.include_router(projects.router)
api_v1_router.include_router(policies.router)
api_v1_router.include_router(environments.router)
api_v1_router.include_router(secrets.router)
api_v1_router.include_router(integrations.router)
api_v1_router.include_router(webhooks.router)
api_v1_router.include_router(notifications.router)
api_v1_router.include_router(orchestrator.router)
api_v1_router.include_router(runs.router)
api_v1_router.include_router(findings.router)
api_v1_router.include_router(artifacts.router)
api_v1_router.include_router(logs.router)
api_v1_router.include_router(cache.router)

__all__ = ["api_v1_router"]

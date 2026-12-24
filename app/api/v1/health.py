from fastapi import APIRouter, Response

from app.db.session import check_db_health
from app.schemas.domain import HealthRead, ReadinessRead
from app.services.storage_service import StorageService

router = APIRouter(tags=["health"])


def build_health_router(storage_service: StorageService) -> APIRouter:
    health_router = APIRouter(tags=["health"])

    @health_router.get("/healthz", response_model=HealthRead)
    def liveness() -> HealthRead:
        return HealthRead(status="alive")

    @health_router.get("/readyz", response_model=ReadinessRead)
    def readiness(response: Response) -> ReadinessRead:
        db_ok, _ = check_db_health()
        storage_info = storage_service.status(expose_details=False)
        storage_ok = bool(storage_info.get("connected"))
        if not db_ok:
            response.status_code = 503
            return ReadinessRead(
                status="not_ready",
                database="unavailable",
                storage="connected" if storage_ok else "unavailable",
            )
        return ReadinessRead(
            status="ready",
            database="connected",
            storage="connected" if storage_ok else "degraded",
        )

    return health_router

import logging
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy.orm import Session

from app.api.v1.artifacts import get_storage_service
from app.auth.dependencies import get_current_principal
from app.auth.rbac import require_project_role
from app.auth.security import Principal
from app.db.session import get_db
from app.schemas.orchestrator import CacheEntryRead
from app.services.cache_service import (
    CacheIntegrityError,
    CacheScopePermissionError,
    ScopedCacheService,
)
from app.services.storage_service import AwsServiceError, StorageService

logger = logging.getLogger("sentinelci.api.cache")

router = APIRouter(prefix="/projects/{project_id}/cache", tags=["cache"])

_cache_service = ScopedCacheService()


def get_cache_service() -> ScopedCacheService:
    return _cache_service


@router.post("/evict-expired")
def evict_project_cache(
    project_id: uuid.UUID,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    cache_service: ScopedCacheService = Depends(get_cache_service),
) -> dict[str, int]:
    require_project_role(db, principal, project_id, min_role="maintainer")
    removed = cache_service.evict_expired(db=db, project_id=project_id)
    return {"evicted": removed}


@router.put("/{cache_key:path}", response_model=CacheEntryRead)
async def put_project_cache(
    project_id: uuid.UUID,
    cache_key: str,
    request: Request,
    trust_level: Literal["trusted", "untrusted_fork"] = Query(default="trusted"),
    target_scope: Literal["trusted", "fork"] | None = Query(default=None),
    ttl_hours: int = Query(default=168, ge=1, le=720),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    storage: StorageService = Depends(get_storage_service),
    cache_service: ScopedCacheService = Depends(get_cache_service),
):
    project, _ = require_project_role(db, principal, project_id, min_role="developer")

    body = await request.body()
    try:
        return cache_service.put_cache(
            db=db,
            storage=storage,
            project=project,
            cache_key=cache_key,
            payload=body,
            trust_level=trust_level,
            target_scope=target_scope,
            ttl_hours=ttl_hours,
        )
    except CacheScopePermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except AwsServiceError as exc:
        corr_id = uuid.uuid4().hex[:12]
        logger.exception("Cache store failed [corr_id=%s]", corr_id)
        raise HTTPException(
            status_code=503,
            detail=f"Cache storage unavailable (reference: {corr_id}).",
        ) from exc


@router.get("/{cache_key:path}")
def get_project_cache(
    project_id: uuid.UUID,
    cache_key: str,
    trust_level: Literal["trusted", "untrusted_fork"] = Query(default="trusted"),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    storage: StorageService = Depends(get_storage_service),
    cache_service: ScopedCacheService = Depends(get_cache_service),
) -> Response:
    project, _ = require_project_role(db, principal, project_id, min_role="viewer")

    try:
        hit = cache_service.get_cache(
            db=db,
            storage=storage,
            project=project,
            cache_key=cache_key,
            trust_level=trust_level,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except CacheIntegrityError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except AwsServiceError as exc:
        corr_id = uuid.uuid4().hex[:12]
        logger.exception("Cache retrieval failed [corr_id=%s]", corr_id)
        raise HTTPException(
            status_code=503,
            detail=f"Cache storage unavailable (reference: {corr_id}).",
        ) from exc

    if hit is None:
        raise HTTPException(status_code=404, detail="Cache miss.")

    entry, data = hit
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={
            "X-Cache-Scope": entry.trust_scope,
            "X-Cache-SHA256": entry.sha256,
        },
    )

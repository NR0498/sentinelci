"""Internal/authenticated Prometheus metrics endpoint."""

from __future__ import annotations

import hmac
import os

from fastapi import APIRouter, Depends, Header, HTTPException, Response
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.db.models import PipelineJob
from app.db.session import get_db
from app.observability.metrics import METRICS

router = APIRouter(tags=["observability"])


def _verify_metrics_access(
    x_metrics_token: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
) -> None:
    expected = (
        os.getenv("SENTINELCI_METRICS_TOKEN", "").strip()
        or os.getenv("SENTINELCI_WORKER_TOKEN", "").strip()
    )
    env = os.getenv("APP_ENV", os.getenv("SENTINELCI_ENV", "local")).strip().lower()
    if not expected:
        if env != "local":
            raise HTTPException(
                status_code=503,
                detail="Metrics endpoint requires SENTINELCI_METRICS_TOKEN in non-local envs.",
            )
        return

    provided = (x_metrics_token or "").strip()
    if not provided and authorization and authorization.lower().startswith("bearer "):
        provided = authorization[7:].strip()

    if not provided or not hmac.compare_digest(provided, expected):
        raise HTTPException(status_code=401, detail="Invalid or missing metrics token.")


@router.get("/metrics", include_in_schema=False)
def prometheus_metrics(
    _auth: None = Depends(_verify_metrics_access),
    db: Session = Depends(get_db),
) -> Response:
    try:
        queued_count = (
            db.scalar(
                select(func.count())
                .select_from(PipelineJob)
                .where(PipelineJob.status == "queued")
            )
            or 0
        )
        running_count = (
            db.scalar(
                select(func.count())
                .select_from(PipelineJob)
                .where(PipelineJob.status == "running")
            )
            or 0
        )
        METRICS.set_gauge("sentinelci_queue_depth", float(queued_count))
        METRICS.set_gauge("sentinelci_worker_active_jobs", float(running_count))
    except SQLAlchemyError:
        pass
    payload = METRICS.render_prometheus()
    return Response(
        content=payload,
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )

import logging
import uuid
from contextlib import asynccontextmanager
from logging.config import dictConfig
from pathlib import Path

from fastapi import Depends, FastAPI, File, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session

from app.api.v1 import api_v1_router
from app.api.v1.artifacts import set_storage_service
from app.api.v1.health import build_health_router
from app.aws_service import (
    ArtifactTooLargeError,
    AwsArtifactService,
    AwsServiceError,
)
from app.db.session import get_db, init_db


dictConfig(
    {
        "version": 1,
        "disable_existing_loggers": False,
        "formatters": {
            "default": {
                "format": "%(asctime)s | %(levelname)s | %(name)s | %(message)s",
            }
        },
        "handlers": {
            "console": {
                "class": "logging.StreamHandler",
                "formatter": "default",
            }
        },
        "root": {"handlers": ["console"], "level": "INFO"},
    }
)

logger = logging.getLogger("sentinelci.api")

aws_service = AwsArtifactService()
set_storage_service(aws_service)
dashboard_dir = Path(__file__).resolve().parent / "dashboard"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(title="SentinelCI API", version="1.1.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(build_health_router(aws_service))
app.include_router(api_v1_router)


@app.middleware("http")
async def log_requests(request: Request, call_next):
    logger.info("Incoming request %s %s", request.method, request.url.path)
    response = await call_next(request)
    logger.info(
        "Completed request %s %s with status %s",
        request.method,
        request.url.path,
        response.status_code,
    )
    return response


@app.get("/")
def home():
    logger.info("Serving home endpoint")
    return {"message": "SentinelCI is running"}


@app.get("/health")
def health():
    logger.info("Health check requested")
    return {"status": "healthy"}


@app.get("/api/aws/status")
def aws_status():
    return aws_service.status()


@app.post("/api/artifacts/upload")
def upload_artifact(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    if not file.filename:
        raise HTTPException(status_code=400, detail="A filename is required.")
    try:
        result = aws_service.upload(
            file.file,
            file.filename,
            file.content_type or "application/octet-stream",
        )
        # Index uploaded artifact metadata in DB when full upload payload is present.
        if (
            isinstance(result, dict)
            and "key" in result
            and "sha256" in result
            and "size_bytes" in result
            and "artifact_id" not in result
        ):
            record = aws_service.persist_artifact_record(db=db, upload_result=result)
            result["artifact_id"] = str(record.id)
        return result
    except ArtifactTooLargeError as exc:
        raise HTTPException(status_code=413, detail=str(exc)) from exc
    except AwsServiceError as exc:
        corr_id = uuid.uuid4().hex[:12]
        logger.exception("Artifact upload failed [corr_id=%s]", corr_id)
        raise HTTPException(
            status_code=503,
            detail=f"Artifact storage unavailable (reference: {corr_id}).",
        ) from exc


@app.get("/api/artifacts")
def list_artifacts():
    try:
        return {"artifacts": aws_service.list_artifacts()}
    except AwsServiceError as exc:
        corr_id = uuid.uuid4().hex[:12]
        logger.exception("Artifact listing failed [corr_id=%s]", corr_id)
        raise HTTPException(
            status_code=503,
            detail=f"Artifact storage unavailable (reference: {corr_id}).",
        ) from exc


@app.get("/api/notifications")
def list_notifications():
    try:
        return {"notifications": aws_service.receive_notifications()}
    except AwsServiceError as exc:
        corr_id = uuid.uuid4().hex[:12]
        logger.exception("Notification retrieval failed [corr_id=%s]", corr_id)
        raise HTTPException(
            status_code=503,
            detail=f"Notification queue unavailable (reference: {corr_id}).",
        ) from exc


@app.get("/dashboard", include_in_schema=False)
def dashboard():
    return FileResponse(dashboard_dir / "index.html")


if dashboard_dir.exists():
    app.mount(
        "/dashboard-assets",
        StaticFiles(directory=dashboard_dir),
        name="dashboard-assets",
    )

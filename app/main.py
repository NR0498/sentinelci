import logging
import os
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, File, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session

from app.api.v1 import api_v1_router
from app.api.v1.artifacts import set_storage_service
from app.api.v1.health import build_health_router
from app.api.v1.metrics import router as metrics_router
from app.auth.rate_limit import RateLimitMiddleware, SlidingWindowRateLimiter
from app.aws_service import (
    ArtifactTooLargeError,
    AwsArtifactService,
    AwsServiceError,
)
from app.db.session import get_db, init_db
from app.observability import (
    METRICS,
    bind_log_context,
    clear_log_context,
    configure_json_logging,
    format_traceparent,
    new_span_id,
    parse_traceparent,
)

configure_json_logging()

logger = logging.getLogger("sentinelci.api")

DEFAULT_ALLOWED_ORIGINS = (
    "http://127.0.0.1:8080,"
    "http://localhost:8080,"
    "http://127.0.0.1:3000,"
    "http://localhost:3000"
)


def resolve_allowed_origins() -> list[str]:
    raw = os.getenv("ALLOWED_ORIGINS", DEFAULT_ALLOWED_ORIGINS)
    origins = [
        origin.strip().rstrip("/")
        for origin in raw.split(",")
        if origin.strip() and origin.strip() != "*"
    ]
    return origins or ["http://127.0.0.1:8080"]


aws_service = AwsArtifactService()
set_storage_service(aws_service)
rate_limiter = SlidingWindowRateLimiter(
    max_requests=int(os.getenv("RATE_LIMIT_REQUESTS_PER_MINUTE", "600")),
    window_seconds=60,
)
dashboard_dir = Path(__file__).resolve().parent / "dashboard"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    default_seed = "true" if os.getenv("VERCEL") == "1" else ""
    if os.getenv("SENTINELCI_AUTO_SEED_DEMO", default_seed).strip().lower() in {
        "1",
        "true",
        "yes",
    }:
        try:
            from app.db.session import SessionLocal
            from scripts.seed_demo import seed_demo_workspace

            with SessionLocal() as db:
                info = seed_demo_workspace(db)
                logger.info("Auto-seeded demo workspace: %s", info)
        except Exception as exc:
            logger.warning("Auto-seed demo skipped: %s", exc)
    yield


app = FastAPI(title="SentinelCI API", version="1.2.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=resolve_allowed_origins(),
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=[
        "Authorization",
        "Content-Type",
        "X-Worker-Token",
        "X-Request-ID",
        "X-Metrics-Token",
        "traceparent",
    ],
)
app.add_middleware(RateLimitMiddleware, limiter=rate_limiter)
app.include_router(build_health_router(aws_service))
app.include_router(metrics_router)
app.include_router(api_v1_router)


@app.middleware("http")
async def security_headers_and_request_logging(request: Request, call_next):
    request_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex[:12]
    trace_id, _parent_span_id = parse_traceparent(request.headers.get("traceparent"))
    span_id = new_span_id()
    started = time.perf_counter()

    clear_log_context()
    bind_log_context(
        request_id=request_id,
        trace_id=trace_id,
        span_id=span_id,
        method=request.method,
        path=request.url.path,
    )
    logger.info("Incoming request %s %s", request.method, request.url.path)

    try:
        response = await call_next(request)
    except Exception:
        elapsed = time.perf_counter() - started
        METRICS.record_http_request(request.method, request.url.path, 500, elapsed)
        logger.exception(
            "Unhandled exception on %s %s",
            request.method,
            request.url.path,
            extra={"status_code": 500, "latency_ms": round(elapsed * 1000.0, 2)},
        )
        clear_log_context()
        raise

    elapsed = time.perf_counter() - started
    METRICS.record_http_request(
        request.method, request.url.path, response.status_code, elapsed
    )
    response.headers["X-Request-ID"] = request_id
    response.headers["traceparent"] = format_traceparent(trace_id, span_id)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )
    clerk_origin = ""
    try:
        from app.auth.clerk import get_clerk_config

        clerk_cfg = get_clerk_config()
        if clerk_cfg["enabled"] and clerk_cfg["frontend_api"]:
            clerk_origin = f" https://{clerk_cfg['frontend_api']}"
    except Exception:
        clerk_origin = ""

    script_src = (
        f"'self'{clerk_origin} https://challenges.cloudflare.com"
        if clerk_origin
        else "'self'"
    )
    connect_src = (
        f"'self' https://api.github.com{clerk_origin} https://clerk-telemetry.com"
        if clerk_origin
        else "'self' https://api.github.com"
    )
    img_src = (
        f"'self' data: blob: https://img.clerk.com{clerk_origin}"
        if clerk_origin
        else "'self' data: blob:"
    )
    frame_src = (
        f"frame-src 'self'{clerk_origin} https://challenges.cloudflare.com; "
        if clerk_origin
        else ""
    )
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        f"script-src {script_src}; "
        "style-src 'self' 'unsafe-inline'; "
        if clerk_origin
        else (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self'; "
        )
    ) + (
        "font-src 'self' data:; "
        f"img-src {img_src}; "
        "media-src 'self' blob:; "
        f"connect-src {connect_src}; "
        f"{frame_src}"
        "frame-ancestors 'none'; "
        "base-uri 'self'"
    )
    env = os.getenv("APP_ENV", os.getenv("SENTINELCI_ENV", "local")).strip().lower()
    if env != "local" or request.url.scheme == "https":
        response.headers["Strict-Transport-Security"] = (
            "max-age=63072000; includeSubDomains"
        )
    logger.info(
        "Completed request %s %s with status %s",
        request.method,
        request.url.path,
        response.status_code,
        extra={
            "status_code": response.status_code,
            "latency_ms": round(elapsed * 1000.0, 2),
        },
    )
    clear_log_context()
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

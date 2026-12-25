import hmac
import os
import uuid
from datetime import timezone

import jwt
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.clerk import get_clerk_config, sync_clerk_user, verify_clerk_token
from app.auth.security import (
    SESSION_COOKIE_NAME,
    Principal,
    decode_access_token,
    hash_api_token,
)
from app.db.base import utc_now
from app.db.models import ApiToken, User
from app.db.session import get_db

_LOCAL_WORKER_TOKEN = "sentinelci-local-worker-token"


def _extract_bearer_token(request: Request) -> str | None:
    auth_header = request.headers.get("Authorization", "").strip()
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip() or None
    cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_token:
        return cookie_token.strip() or None
    return None


def _authenticate_api_token(raw_token: str, db: Session) -> Principal:
    token_hash = hash_api_token(raw_token)
    record = db.scalar(select(ApiToken).where(ApiToken.token_hash == token_hash))
    if record is None or record.revoked_at is not None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or revoked API token.",
        )

    now = utc_now()
    if record.expires_at is not None:
        exp = record.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if exp <= now:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="API token has expired.",
            )

    user = db.get(User, record.user_id)
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is inactive.",
        )

    record.last_used_at = now
    db.commit()

    return Principal(
        user_id=user.id,
        email=user.email,
        display_name=user.display_name,
        auth_method="api_token",
        scopes=frozenset(record.scopes or []),
        token_org_id=record.organization_id,
    )


def _authenticate_jwt(raw_token: str, db: Session) -> Principal:
    try:
        header = jwt.get_unverified_header(raw_token)
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token.",
        ) from exc

    if header.get("alg") == "RS256" and get_clerk_config()["enabled"]:
        try:
            claims = verify_clerk_token(raw_token)
            user = sync_clerk_user(db, claims)
        except (jwt.PyJWTError, KeyError, ValueError) as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired Clerk session token.",
            ) from exc
        if not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User account is inactive.",
            )
        return Principal(
            user_id=user.id,
            email=user.email,
            display_name=user.display_name,
            auth_method="clerk_jwt",
            scopes=frozenset({"read", "write", "admin"}),
        )

    try:
        claims = decode_access_token(raw_token)
        user_id = uuid.UUID(str(claims["sub"]))
    except (jwt.PyJWTError, KeyError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token.",
        ) from exc

    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account not found or inactive.",
        )

    return Principal(
        user_id=user.id,
        email=user.email,
        display_name=user.display_name,
        auth_method="jwt",
        scopes=frozenset(claims.get("scopes") or ["read", "write"]),
    )


def get_current_principal(
    request: Request,
    db: Session = Depends(get_db),
) -> Principal:
    raw_token = _extract_bearer_token(request)
    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if raw_token.startswith("sci_"):
        return _authenticate_api_token(raw_token, db)
    return _authenticate_jwt(raw_token, db)


def get_worker_token_secret() -> str:
    env = os.getenv("APP_ENV", os.getenv("SENTINELCI_ENV", "local")).strip().lower()
    configured = os.getenv("SENTINELCI_WORKER_TOKEN", "").strip()
    if configured:
        return configured
    if env != "local":
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Worker authentication is not configured.",
        )
    return _LOCAL_WORKER_TOKEN


def require_worker_auth(
    request: Request,
    db: Session = Depends(get_db),
) -> str:
    """Authenticate pull-only workers via dedicated worker token or worker-scoped API token."""
    header_token = request.headers.get("X-Worker-Token", "").strip()
    if header_token:
        expected = get_worker_token_secret()
        if hmac.compare_digest(header_token, expected):
            return "worker-token"
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid worker authentication token.",
        )

    bearer = _extract_bearer_token(request)
    if bearer:
        principal = (
            _authenticate_api_token(bearer, db)
            if bearer.startswith("sci_")
            else _authenticate_jwt(bearer, db)
        )
        if "worker:execute" in principal.scopes or "admin" in principal.scopes:
            return f"principal:{principal.user_id}"
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Principal lacks 'worker:execute' scope.",
        )

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Worker authentication required.",
    )

import os
import secrets as py_secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Literal
from urllib.parse import urlencode

import requests
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.auth.clerk import get_clerk_config
from app.auth.dependencies import get_current_principal
from app.auth.rbac import require_org_role
from app.auth.security import (
    SESSION_COOKIE_NAME,
    Principal,
    create_access_token,
    decode_access_token,
    generate_api_token,
)
from app.db.base import utc_now
from app.db.models import ApiToken, AuditLog, Membership, User
from app.db.session import detect_database_provider, get_db

router = APIRouter(tags=["auth"])


class AuthConfigResponse(BaseModel):
    clerk_enabled: bool
    clerk_publishable_key: str | None = None
    clerk_frontend_api: str | None = None
    database_provider: str
    local_auth_enabled: bool = True


@router.get("/auth/config", response_model=AuthConfigResponse)
def get_auth_config() -> AuthConfigResponse:
    clerk_cfg = get_clerk_config()
    return AuthConfigResponse(
        clerk_enabled=bool(clerk_cfg["enabled"]),
        clerk_publishable_key=clerk_cfg["publishable_key"],
        clerk_frontend_api=clerk_cfg["frontend_api"],
        database_provider=detect_database_provider(),
        local_auth_enabled=True,
    )


class AuthRegisterRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    display_name: str = Field(min_length=1, max_length=120)
    external_subject: str | None = Field(default=None, max_length=255)


class UserRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: str
    display_name: str
    is_active: bool
    created_at: datetime


class AuthSessionResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserRead


class ApiTokenCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    organization_id: uuid.UUID | None = None
    scopes: list[str] = Field(default_factory=lambda: ["read", "write"])
    expires_in_days: int | None = Field(default=30, ge=1, le=365)


class ApiTokenRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    organization_id: uuid.UUID | None
    token_prefix: str
    scopes: list[str]
    expires_at: datetime | None
    revoked_at: datetime | None
    last_used_at: datetime | None
    created_at: datetime


class ApiTokenCreatedResponse(ApiTokenRead):
    plaintext_token: str


class MembershipUpsertRequest(BaseModel):
    user_id: uuid.UUID
    role: Literal["owner", "admin", "maintainer", "developer", "viewer"]


class MembershipRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    organization_id: uuid.UUID
    user_id: uuid.UUID
    role: str
    created_at: datetime


def _set_session_cookie(response: Response, token: str) -> None:
    env = os.getenv("APP_ENV", os.getenv("SENTINELCI_ENV", "local")).strip().lower()
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        secure=(env != "local"),
        samesite="lax",
        max_age=3600,
    )


def _exchange_github_oauth_code(code: str) -> dict[str, str]:
    client_id = os.getenv("GITHUB_OAUTH_CLIENT_ID", "").strip()
    client_secret = os.getenv("GITHUB_OAUTH_CLIENT_SECRET", "").strip()
    if not client_id or not client_secret:
        raise HTTPException(
            status_code=503,
            detail="GitHub OAuth is not configured on this server.",
        )

    token_resp = requests.post(
        "https://github.com/login/oauth/access_token",
        headers={"Accept": "application/json"},
        json={
            "client_id": client_id,
            "client_secret": client_secret,
            "code": code,
        },
        timeout=15,
    )
    token_resp.raise_for_status()
    access_token = token_resp.json().get("access_token")
    if not access_token:
        raise HTTPException(status_code=401, detail="GitHub OAuth exchange failed.")

    user_resp = requests.get(
        "https://api.github.com/user",
        headers={
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/vnd.github+json",
        },
        timeout=15,
    )
    user_resp.raise_for_status()
    data = user_resp.json()
    login = str(data.get("login") or "github-user")
    email = str(data.get("email") or f"{login}@users.noreply.github.com")
    return {
        "email": email.lower(),
        "display_name": str(data.get("name") or login),
        "external_subject": f"github:{data.get('id', login)}",
    }


@router.post(
    "/auth/register",
    response_model=AuthSessionResponse,
    status_code=status.HTTP_201_CREATED,
)
def register_or_login_user(
    payload: AuthRegisterRequest,
    response: Response,
    db: Session = Depends(get_db),
) -> AuthSessionResponse:
    email = payload.email.strip().lower()
    user = db.scalar(select(User).where(User.email == email))
    action = "user.login"
    if user is None:
        user = User(
            email=email,
            display_name=payload.display_name.strip(),
            external_subject=payload.external_subject,
            is_active=True,
        )
        db.add(user)
        try:
            db.flush()
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(
                status_code=409, detail="User with this identity already exists."
            ) from exc
        action = "user.registered"

    token = create_access_token(
        user_id=user.id,
        email=user.email,
        display_name=user.display_name,
    )
    _set_session_cookie(response, token)
    db.add(
        AuditLog(
            actor=user.email,
            action=action,
            resource_type="user",
            resource_id=str(user.id),
            details={"email": user.email},
        )
    )
    db.commit()
    db.refresh(user)
    return AuthSessionResponse(
        access_token=token,
        user=UserRead.model_validate(user),
    )


@router.get("/auth/github/login")
def github_oauth_login() -> dict[str, str]:
    client_id = os.getenv("GITHUB_OAUTH_CLIENT_ID", "").strip()
    redirect_uri = os.getenv("GITHUB_OAUTH_REDIRECT_URI", "").strip()
    if not client_id:
        raise HTTPException(
            status_code=503, detail="GitHub OAuth is not configured."
        )
    state_token = create_access_token(
        user_id=uuid.uuid4(),
        email="oauth-state@sentinelci.local",
        display_name=py_secrets.token_hex(8),
        scopes=["oauth_state"],
        expires_minutes=10,
    )
    params = {
        "client_id": client_id,
        "scope": "read:user user:email",
        "state": state_token,
    }
    if redirect_uri:
        params["redirect_uri"] = redirect_uri
    return {
        "authorization_url": (
            f"https://github.com/login/oauth/authorize?{urlencode(params)}"
        ),
        "state": state_token,
    }


@router.get("/auth/github/callback", response_model=AuthSessionResponse)
def github_oauth_callback(
    code: str = Query(min_length=1),
    state: str = Query(min_length=1),
    response: Response = None,  # type: ignore[assignment]
    db: Session = Depends(get_db),
) -> AuthSessionResponse:
    try:
        claims = decode_access_token(state)
        if "oauth_state" not in (claims.get("scopes") or []):
            raise ValueError("Invalid state scope")
    except Exception as exc:
        raise HTTPException(
            status_code=401, detail="Invalid or expired OAuth state parameter."
        ) from exc

    profile = _exchange_github_oauth_code(code)
    user = db.scalar(
        select(User).where(User.external_subject == profile["external_subject"])
    )
    if user is None:
        user = db.scalar(select(User).where(User.email == profile["email"]))
    if user is None:
        user = User(
            email=profile["email"],
            display_name=profile["display_name"],
            external_subject=profile["external_subject"],
            is_active=True,
        )
        db.add(user)
        db.flush()

    token = create_access_token(
        user_id=user.id, email=user.email, display_name=user.display_name
    )
    if response is not None:
        _set_session_cookie(response, token)
    db.add(
        AuditLog(
            actor=user.email,
            action="user.oauth_login",
            resource_type="user",
            resource_id=str(user.id),
            details={"provider": "github"},
        )
    )
    db.commit()
    db.refresh(user)
    return AuthSessionResponse(
        access_token=token, user=UserRead.model_validate(user)
    )


@router.get("/auth/me", response_model=UserRead)
def get_me(
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> User:
    user = db.get(User, principal.user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found.")
    return user


@router.post("/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(response: Response) -> Response:
    response.delete_cookie(SESSION_COOKIE_NAME)
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@router.post(
    "/auth/tokens",
    response_model=ApiTokenCreatedResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_api_token(
    payload: ApiTokenCreate,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> ApiTokenCreatedResponse:
    if payload.organization_id is not None:
        require_org_role(db, principal, payload.organization_id, min_role="developer")

    plaintext, prefix, digest = generate_api_token()
    expires_at = (
        utc_now() + timedelta(days=payload.expires_in_days)
        if payload.expires_in_days is not None
        else None
    )
    record = ApiToken(
        user_id=principal.user_id,
        organization_id=payload.organization_id,
        name=payload.name.strip(),
        token_prefix=prefix,
        token_hash=digest,
        scopes=payload.scopes,
        expires_at=expires_at,
    )
    db.add(record)
    db.flush()
    db.add(
        AuditLog(
            organization_id=payload.organization_id,
            actor=principal.email,
            action="api_token.created",
            resource_type="api_token",
            resource_id=str(record.id),
            details={"name": record.name, "scopes": record.scopes},
        )
    )
    db.commit()
    db.refresh(record)
    return ApiTokenCreatedResponse(
        **ApiTokenRead.model_validate(record).model_dump(),
        plaintext_token=plaintext,
    )


@router.get("/auth/tokens", response_model=list[ApiTokenRead])
def list_api_tokens(
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> list[ApiToken]:
    return list(
        db.scalars(
            select(ApiToken)
            .where(ApiToken.user_id == principal.user_id)
            .order_by(ApiToken.created_at.desc())
        ).all()
    )


@router.delete("/auth/tokens/{token_id}", status_code=status.HTTP_204_NO_CONTENT)
def revoke_api_token(
    token_id: uuid.UUID,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> Response:
    record = db.get(ApiToken, token_id)
    if record is None or record.user_id != principal.user_id:
        raise HTTPException(status_code=404, detail="API token not found.")
    record.revoked_at = datetime.now(timezone.utc)
    db.add(
        AuditLog(
            organization_id=record.organization_id,
            actor=principal.email,
            action="api_token.revoked",
            resource_type="api_token",
            resource_id=str(record.id),
            details={"name": record.name},
        )
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/organizations/{organization_id}/members",
    response_model=MembershipRead,
    status_code=status.HTTP_201_CREATED,
)
def upsert_organization_member(
    organization_id: uuid.UUID,
    payload: MembershipUpsertRequest,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> Membership:
    require_org_role(db, principal, organization_id, min_role="admin")
    target_user = db.get(User, payload.user_id)
    if target_user is None:
        raise HTTPException(status_code=404, detail="Target user not found.")

    membership = db.scalar(
        select(Membership).where(
            Membership.organization_id == organization_id,
            Membership.user_id == payload.user_id,
        )
    )
    if membership is None:
        membership = Membership(
            organization_id=organization_id,
            user_id=payload.user_id,
            role=payload.role,
        )
        db.add(membership)
        db.flush()
    else:
        membership.role = payload.role

    db.add(
        AuditLog(
            organization_id=organization_id,
            actor=principal.email,
            action="membership.updated",
            resource_type="membership",
            resource_id=str(membership.id),
            details={"user_id": str(payload.user_id), "role": payload.role},
        )
    )
    db.commit()
    db.refresh(membership)
    return membership


@router.get(
    "/organizations/{organization_id}/members",
    response_model=list[MembershipRead],
)
def list_organization_members(
    organization_id: uuid.UUID,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> list[Membership]:
    require_org_role(db, principal, organization_id, min_role="viewer")
    return list(
        db.scalars(
            select(Membership)
            .where(Membership.organization_id == organization_id)
            .order_by(Membership.created_at.asc())
        ).all()
    )

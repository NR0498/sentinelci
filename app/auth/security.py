import hashlib
import os
import secrets
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt

SESSION_COOKIE_NAME = "sentinelci_session"
_LOCAL_DEV_JWT_SECRET = "sentinelci-local-dev-jwt-secret-change-in-production-32b"


class AuthConfigurationError(RuntimeError):
    """Raised when auth secrets are missing or weak outside APP_ENV=local."""


@dataclass(frozen=True)
class Principal:
    user_id: uuid.UUID
    email: str
    display_name: str
    auth_method: str  # "jwt" | "api_token" | "worker"
    scopes: frozenset[str] = field(default_factory=lambda: frozenset({"read", "write"}))
    token_org_id: uuid.UUID | None = None


def get_jwt_secret() -> str:
    env = os.getenv("APP_ENV", os.getenv("SENTINELCI_ENV", "local")).strip().lower()
    configured = os.getenv("SENTINELCI_JWT_SECRET", "").strip()
    if configured:
        if env != "local" and len(configured) < 32:
            raise AuthConfigurationError(
                "SENTINELCI_JWT_SECRET must be at least 32 characters outside APP_ENV=local."
            )
        return configured
    if env != "local":
        raise AuthConfigurationError(
            "SENTINELCI_JWT_SECRET must be set when APP_ENV is not 'local'."
        )
    return _LOCAL_DEV_JWT_SECRET


def create_access_token(
    user_id: uuid.UUID,
    email: str,
    display_name: str,
    scopes: list[str] | None = None,
    expires_minutes: int = 60,
) -> str:
    now = datetime.now(timezone.utc)
    payload: dict[str, Any] = {
        "sub": str(user_id),
        "email": email,
        "name": display_name,
        "scopes": scopes or ["read", "write", "admin"],
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=expires_minutes)).timestamp()),
        "iss": "sentinelci",
    }
    return jwt.encode(payload, get_jwt_secret(), algorithm="HS256")


def decode_access_token(token: str) -> dict[str, Any]:
    return jwt.decode(
        token,
        get_jwt_secret(),
        algorithms=["HS256"],
        issuer="sentinelci",
    )


def generate_api_token() -> tuple[str, str, str]:
    """Return (plaintext_token, token_prefix, sha256_hash)."""
    raw = f"sci_{secrets.token_urlsafe(32)}"
    prefix = raw[:12]
    digest = hash_api_token(raw)
    return raw, prefix, digest


def hash_api_token(plaintext: str) -> str:
    return hashlib.sha256(plaintext.encode("utf-8")).hexdigest()

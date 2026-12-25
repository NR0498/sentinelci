"""Clerk JWT verification (RS256 JWKS) and user synchronization helpers."""

from __future__ import annotations

import base64
import logging
import os
from functools import lru_cache
from typing import Any

import jwt
import requests
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Membership, Organization, User

logger = logging.getLogger("sentinelci.clerk")


def get_clerk_publishable_key() -> str:
    return (
        os.getenv("CLERK_PUBLISHABLE_KEY")
        or os.getenv("NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY")
        or ""
    ).strip()


def derive_clerk_frontend_api(publishable_key: str) -> str | None:
    """Decode Clerk frontend API domain from pk_test_... / pk_live_... key."""
    if not publishable_key or "_" not in publishable_key:
        return None
    parts = publishable_key.split("_", 2)
    if len(parts) < 3 or parts[0] != "pk":
        return None
    encoded = parts[2]
    padded = encoded + "=" * (-len(encoded) % 4)
    try:
        decoded = base64.b64decode(padded).decode("utf-8").strip()
    except Exception:
        return None
    domain = decoded.rstrip("$").strip()
    if not domain or "." not in domain or "/" in domain or " " in domain:
        return None
    return domain


def get_clerk_config() -> dict[str, Any]:
    pk = get_clerk_publishable_key()
    frontend_api = (
        os.getenv("CLERK_FRONTEND_API", "").strip()
        or derive_clerk_frontend_api(pk)
    )
    issuer = os.getenv("CLERK_ISSUER", "").strip()
    if not issuer and frontend_api:
        issuer = f"https://{frontend_api}"
    jwks_url = os.getenv("CLERK_JWKS_URL", "").strip()
    if not jwks_url and issuer:
        jwks_url = f"{issuer.rstrip('/')}/.well-known/jwks.json"
    enabled = bool(pk and jwks_url and issuer)
    return {
        "enabled": enabled,
        "publishable_key": pk if enabled else None,
        "frontend_api": frontend_api if enabled else None,
        "issuer": issuer if enabled else None,
        "jwks_url": jwks_url if enabled else None,
    }


@lru_cache(maxsize=4)
def _jwk_client(jwks_url: str) -> jwt.PyJWKClient:
    return jwt.PyJWKClient(jwks_url, cache_keys=True, lifespan=300)


def verify_clerk_token(raw_token: str) -> dict[str, Any]:
    cfg = get_clerk_config()
    if not cfg["enabled"] or not cfg["jwks_url"] or not cfg["issuer"]:
        raise jwt.InvalidTokenError("Clerk authentication is not configured.")
    signing_key = _jwk_client(cfg["jwks_url"]).get_signing_key_from_jwt(raw_token)
    return jwt.decode(
        raw_token,
        signing_key.key,
        algorithms=["RS256"],
        issuer=cfg["issuer"],
        options={"verify_aud": False},
    )


def _fetch_clerk_profile(clerk_user_id: str) -> tuple[str | None, str | None]:
    secret_key = os.getenv("CLERK_SECRET_KEY", "").strip()
    if not secret_key:
        return None, None
    try:
        resp = requests.get(
            f"https://api.clerk.com/v1/users/{clerk_user_id}",
            headers={"Authorization": f"Bearer {secret_key}"},
            timeout=5,
        )
        if not resp.ok:
            return None, None
        data = resp.json()
        emails = data.get("email_addresses") or []
        primary_id = data.get("primary_email_address_id")
        email = None
        for entry in emails:
            if entry.get("id") == primary_id:
                email = entry.get("email_address")
                break
        if not email and emails:
            email = emails[0].get("email_address")
        full_name = " ".join(
            part
            for part in (data.get("first_name"), data.get("last_name"))
            if part
        ).strip()
        display_name = full_name or data.get("username") or None
        return email, display_name
    except requests.RequestException as exc:
        logger.warning("Clerk user lookup failed: %s", exc)
        return None, None


def sync_clerk_user(db: Session, claims: dict[str, Any]) -> User:
    sub = str(claims.get("sub", "")).strip()
    if not sub:
        raise ValueError("Clerk token missing 'sub' claim.")

    ext_subject = f"clerk:{sub}"
    user = db.scalar(select(User).where(User.external_subject == ext_subject))
    if user is not None:
        return user

    email = (
        claims.get("email")
        or claims.get("primary_email")
        or claims.get("email_address")
    )
    display_name = claims.get("name") or claims.get("full_name")

    if not email:
        fetched_email, fetched_name = _fetch_clerk_profile(sub)
        email = fetched_email or f"{sub}@clerk.sentinelci.local"
        display_name = display_name or fetched_name

    email = str(email).strip().lower()
    display_name = str(display_name or email.split("@")[0]).strip()[:120]

    user = db.scalar(select(User).where(User.email == email))
    if user is None:
        user = User(
            email=email,
            display_name=display_name,
            external_subject=ext_subject,
            is_active=True,
        )
        db.add(user)
        db.flush()
    else:
        if not user.external_subject:
            user.external_subject = ext_subject
        if display_name and user.display_name != display_name:
            user.display_name = display_name

    # Attach to seeded demo org when present, or create a personal org
    existing_membership = db.scalar(
        select(Membership).where(Membership.user_id == user.id)
    )
    if existing_membership is None:
        demo_org = db.scalar(
            select(Organization).where(Organization.slug == "acme-platform-sec")
        )
        if demo_org is not None:
            db.add(
                Membership(
                    organization_id=demo_org.id,
                    user_id=user.id,
                    role="admin",
                )
            )
        else:
            slug_base = "".join(
                ch if ch.isalnum() else "-" for ch in email.split("@")[0].lower()
            ).strip("-") or "workspace"
            org = Organization(
                name=f"{display_name}'s Workspace",
                slug=f"{slug_base}-{sub[-6:].lower()}",
            )
            db.add(org)
            db.flush()
            db.add(
                Membership(
                    organization_id=org.id,
                    user_id=user.id,
                    role="owner",
                )
            )

    db.commit()
    db.refresh(user)
    return user

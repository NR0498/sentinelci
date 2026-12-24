"""Data retention pruning and tenant offboarding services (OBJ-032)."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.db.base import utc_now
from app.db.models import (
    ApiToken,
    AuditLog,
    CacheEntry,
    Organization,
    Project,
    WebhookDelivery,
)


def prune_expired_records(
    db: Session,
    *,
    now: datetime | None = None,
    webhook_retention_days: int = 30,
    token_retention_days: int = 90,
) -> dict[str, int]:
    """Purge expired caches, old processed webhooks, and stale tokens; preserve audit_logs."""
    ts = now or utc_now()
    webhook_cutoff = ts - timedelta(days=max(1, webhook_retention_days))
    token_cutoff = ts - timedelta(days=max(1, token_retention_days))

    expired_caches = db.execute(
        delete(CacheEntry).where(CacheEntry.expires_at <= ts)
    ).rowcount or 0

    stale_webhooks = db.execute(
        delete(WebhookDelivery).where(WebhookDelivery.received_at <= webhook_cutoff)
    ).rowcount or 0

    stale_tokens = db.execute(
        delete(ApiToken).where(
            (ApiToken.revoked_at.is_not(None) & (ApiToken.revoked_at <= token_cutoff))
            | (ApiToken.expires_at.is_not(None) & (ApiToken.expires_at <= token_cutoff))
        )
    ).rowcount or 0

    db.commit()
    return {
        "expired_caches_deleted": int(expired_caches),
        "stale_webhooks_deleted": int(stale_webhooks),
        "stale_tokens_deleted": int(stale_tokens),
    }


def offboard_organization(
    db: Session,
    *,
    organization_id: uuid.UUID,
    actor: str,
) -> dict[str, int | str]:
    """Delete a tenant organization and cascade all projects/runs/secrets while preserving audit."""
    org = db.get(Organization, organization_id)
    if org is None:
        raise LookupError("Organization not found.")

    org_slug = org.slug
    project_count = (
        db.scalar(
            select(func.count())
            .select_from(Project)
            .where(Project.organization_id == organization_id)
        )
        or 0
    )

    tokens_deleted = db.execute(
        delete(ApiToken).where(ApiToken.organization_id == organization_id)
    ).rowcount or 0

    db.delete(org)
    db.flush()

    # Preserve an immutable compliance audit trail after org cascade.
    db.add(
        AuditLog(
            organization_id=None,
            project_id=None,
            actor=actor,
            action="organization.offboarded",
            resource_type="organization",
            resource_id=str(organization_id),
            details={
                "slug": org_slug,
                "projects_deleted": int(project_count),
                "org_tokens_deleted": int(tokens_deleted),
            },
        )
    )
    db.commit()
    return {
        "organization_id": str(organization_id),
        "slug": org_slug,
        "projects_deleted": int(project_count),
        "org_tokens_deleted": int(tokens_deleted),
    }

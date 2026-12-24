import uuid
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.v1.secrets import get_secrets_service
from app.auth.dependencies import get_current_principal
from app.auth.rbac import require_project_role
from app.auth.security import Principal
from app.db.models import AuditLog, NotificationChannel
from app.db.session import get_db
from app.services.notification_service import SSRFBlockedError, validate_webhook_url
from app.services.secrets_service import SecretsService

router = APIRouter(
    prefix="/projects/{project_id}/notifications/channels", tags=["notifications"]
)


class NotificationChannelCreate(BaseModel):
    channel_type: Literal["discord", "slack", "webhook"]
    name: str = Field(min_length=1, max_length=120)
    webhook_url: str = Field(min_length=8, max_length=2048)
    events: list[str] = Field(default_factory=lambda: ["run.passed", "run.failed"])


class NotificationChannelRead(BaseModel):
    """Write-only webhook URL contract: URLs are never returned in plaintext."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    project_id: uuid.UUID
    channel_type: str
    name: str
    kms_key_id: str
    events: list[str]
    is_active: bool
    created_at: datetime
    updated_at: datetime


@router.post(
    "",
    response_model=NotificationChannelRead,
    status_code=status.HTTP_201_CREATED,
)
def create_notification_channel(
    project_id: uuid.UUID,
    payload: NotificationChannelCreate,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    secrets_svc: SecretsService = Depends(get_secrets_service),
) -> NotificationChannel:
    project, _ = require_project_role(db, principal, project_id, min_role="maintainer")

    try:
        safe_url = validate_webhook_url(payload.webhook_url)
    except SSRFBlockedError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    aad = f"{project.organization_id}:{project.id}:notif:{payload.name.strip()}"
    encrypted_url, kms_key_id = secrets_svc.encrypt(safe_url, aad=aad)

    channel = NotificationChannel(
        project_id=project_id,
        channel_type=payload.channel_type,
        name=payload.name.strip(),
        encrypted_webhook_url=encrypted_url,
        kms_key_id=kms_key_id,
        events=payload.events,
        is_active=True,
    )
    db.add(channel)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail=f"Notification channel '{payload.name}' already exists.",
        ) from exc

    db.add(
        AuditLog(
            organization_id=project.organization_id,
            project_id=project.id,
            actor=principal.email,
            action="notification_channel.created",
            resource_type="notification_channel",
            resource_id=str(channel.id),
            details={"name": channel.name, "channel_type": channel.channel_type},
        )
    )
    db.commit()
    db.refresh(channel)
    return channel


@router.get("", response_model=list[NotificationChannelRead])
def list_notification_channels(
    project_id: uuid.UUID,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> list[NotificationChannel]:
    require_project_role(db, principal, project_id, min_role="viewer")
    return list(
        db.scalars(
            select(NotificationChannel)
            .where(NotificationChannel.project_id == project_id)
            .order_by(NotificationChannel.name.asc())
        ).all()
    )


@router.delete("/{channel_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_notification_channel(
    project_id: uuid.UUID,
    channel_id: uuid.UUID,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> Response:
    require_project_role(db, principal, project_id, min_role="maintainer")
    channel = db.get(NotificationChannel, channel_id)
    if channel is None or channel.project_id != project_id:
        raise HTTPException(status_code=404, detail="Notification channel not found.")
    db.delete(channel)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)

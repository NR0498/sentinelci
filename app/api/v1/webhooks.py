import os

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.services.webhook_service import (
    WebhookSignatureError,
    process_github_webhook,
)

router = APIRouter(prefix="/webhooks", tags=["webhooks"])


def _get_github_webhook_secret() -> str:
    secret = os.getenv("GITHUB_WEBHOOK_SECRET", "").strip()
    if not secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="GitHub webhook secret is not configured.",
        )
    return secret


@router.post("/github")
async def github_webhook_ingress(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> dict:
    secret = _get_github_webhook_secret()
    raw_body = await request.body()
    delivery_id = request.headers.get("X-GitHub-Delivery", "").strip()
    event_type = request.headers.get("X-GitHub-Event", "").strip()
    signature = request.headers.get("X-Hub-Signature-256")

    try:
        outcome = process_github_webhook(
            db=db,
            delivery_id=delivery_id,
            event_type=event_type,
            raw_body=raw_body,
            signature_header=signature,
            webhook_secret=secret,
        )
    except WebhookSignatureError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        ) from exc

    response.status_code = (
        status.HTTP_200_OK
        if outcome["status"] == "duplicate"
        else status.HTTP_202_ACCEPTED
    )
    return outcome

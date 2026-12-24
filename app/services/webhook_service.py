import fnmatch
import hashlib
import hmac
import json
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.base import utc_now
from app.db.models import (
    AuditLog,
    GitInstallation,
    PipelineConfig,
    Project,
    SecurityPolicy,
    WebhookDelivery,
)
from app.orchestrator.scheduler import EnvironmentPolicyError, PipelineOrchestrator
from sentinelci_core.pipeline_spec import PipelineSpecError, parse_pipeline_yaml


class WebhookSignatureError(PermissionError):
    """Raised when an inbound webhook fails constant-time HMAC-SHA256 verification."""


def compute_github_signature(raw_body: bytes, secret: str) -> str:
    mac = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return f"sha256={mac}"


def verify_github_signature(
    raw_body: bytes,
    signature_header: str | None,
    secret: str,
) -> bool:
    if not secret or not signature_header:
        return False
    expected = compute_github_signature(raw_body, secret)
    return hmac.compare_digest(expected, signature_header.strip())


def _branch_matches_patterns(branch: str, patterns: list[str] | None) -> bool:
    if not patterns:
        return True
    return any(fnmatch.fnmatch(branch, pattern) for pattern in patterns)


def _schedule_for_repo(
    db: Session,
    repo_full_name: str,
    trigger_event: str,
    branch: str,
    commit_sha: str,
    actor: str,
    trust_level: str,
) -> list[str]:
    projects = list(
        db.scalars(
            select(Project).where(
                Project.repository_full_name == repo_full_name,
                Project.is_active.is_(True),
            )
        ).all()
    )
    triggered_run_ids: list[str] = []
    for project in projects:
        config = db.scalar(
            select(PipelineConfig)
            .where(
                PipelineConfig.project_id == project.id,
                PipelineConfig.is_active.is_(True),
            )
            .order_by(PipelineConfig.version.desc())
        )
        if config is None:
            continue

        policy = db.scalar(
            select(SecurityPolicy).where(SecurityPolicy.project_id == project.id)
        )
        try:
            spec = parse_pipeline_yaml(
                config.raw_yaml,
                org_mandatory_scanners=policy.mandatory_scanners if policy else None,
            )
        except PipelineSpecError:
            continue

        if trigger_event == "push" and spec.triggers.push is not None:
            if not _branch_matches_patterns(branch, spec.triggers.push.branches):
                continue
        elif (
            trigger_event == "pull_request"
            and spec.triggers.pull_request is not None
        ):
            if not _branch_matches_patterns(
                branch, spec.triggers.pull_request.branches
            ):
                continue

        try:
            run = PipelineOrchestrator.schedule_run(
                db=db,
                project=project,
                spec=spec,
                pipeline_config_id=config.id,
                trigger_event=trigger_event,
                branch=branch,
                commit_sha=commit_sha,
                actor=actor,
                trust_level=trust_level,
            )
            triggered_run_ids.append(str(run.id))
        except EnvironmentPolicyError:
            continue

    return triggered_run_ids


def process_github_webhook(
    db: Session,
    delivery_id: str,
    event_type: str,
    raw_body: bytes,
    signature_header: str | None,
    webhook_secret: str,
) -> dict[str, Any]:
    payload_sha = hashlib.sha256(raw_body).hexdigest()

    if not verify_github_signature(raw_body, signature_header, webhook_secret):
        raise WebhookSignatureError("Invalid or missing X-Hub-Signature-256 header.")

    if not delivery_id:
        raise ValueError("Missing X-GitHub-Delivery header.")

    existing = db.scalar(
        select(WebhookDelivery).where(
            WebhookDelivery.provider == "github",
            WebhookDelivery.delivery_id == delivery_id,
        )
    )
    if existing is not None:
        return {
            "status": "duplicate",
            "delivery_id": delivery_id,
            "runs_triggered": [],
        }

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Malformed JSON webhook payload: {exc}") from exc

    delivery = WebhookDelivery(
        provider="github",
        delivery_id=delivery_id,
        event_type=event_type,
        signature_valid=True,
        status="accepted",
        payload_sha256=payload_sha,
    )
    db.add(delivery)
    db.flush()

    triggered_runs: list[str] = []
    trust_level = "trusted"

    if event_type == "push":
        repo_name = str(payload.get("repository", {}).get("full_name") or "")
        ref = str(payload.get("ref") or "")
        branch = ref.removeprefix("refs/heads/") if ref.startswith("refs/heads/") else ref
        commit_sha = str(payload.get("after") or "")
        actor = str(
            payload.get("pusher", {}).get("name")
            or payload.get("sender", {}).get("login")
            or "github-push"
        )
        if repo_name and not payload.get("deleted", False):
            triggered_runs = _schedule_for_repo(
                db=db,
                repo_full_name=repo_name,
                trigger_event="push",
                branch=branch or "main",
                commit_sha=commit_sha,
                actor=actor,
                trust_level="trusted",
            )

    elif event_type == "pull_request":
        action = str(payload.get("action") or "")
        if action in {"opened", "synchronize", "reopened"}:
            pr = payload.get("pull_request") or {}
            base_repo = str(pr.get("base", {}).get("repo", {}).get("full_name") or "")
            head_repo = str(pr.get("head", {}).get("repo", {}).get("full_name") or "")
            is_fork = bool(head_repo and base_repo and head_repo.lower() != base_repo.lower())
            trust_level = "untrusted_fork" if is_fork else "trusted"
            base_branch = str(pr.get("base", {}).get("ref") or "main")
            commit_sha = str(pr.get("head", {}).get("sha") or "")
            actor = str(
                pr.get("user", {}).get("login")
                or payload.get("sender", {}).get("login")
                or "github-pr"
            )
            if base_repo:
                triggered_runs = _schedule_for_repo(
                    db=db,
                    repo_full_name=base_repo,
                    trigger_event="pull_request",
                    branch=base_branch,
                    commit_sha=commit_sha,
                    actor=actor,
                    trust_level=trust_level,
                )

    elif event_type == "installation":
        action = str(payload.get("action") or "")
        inst_id = str(payload.get("installation", {}).get("id") or "")
        if inst_id:
            inst = db.scalar(
                select(GitInstallation).where(
                    GitInstallation.provider == "github",
                    GitInstallation.external_installation_id == inst_id,
                )
            )
            if inst is not None:
                if action in {"deleted", "suspend"}:
                    inst.status = "suspended" if action == "suspend" else "deleted"
                elif action in {"created", "unsuspend"}:
                    inst.status = "active"
                db.add(
                    AuditLog(
                        organization_id=inst.organization_id,
                        actor="github-webhook",
                        action=f"git_installation.{action}",
                        resource_type="git_installation",
                        resource_id=str(inst.id),
                        details={"external_installation_id": inst_id},
                    )
                )

    delivery.status = "processed"
    delivery.processed_at = utc_now()
    db.commit()

    return {
        "status": "accepted",
        "delivery_id": delivery_id,
        "event_type": event_type,
        "trust_level": trust_level,
        "runs_triggered": triggered_runs,
    }

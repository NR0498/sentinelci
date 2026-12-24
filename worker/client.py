import os
import uuid
from typing import Any

import requests

from worker.observability import build_traceparent


class ControlPlaneError(RuntimeError):
    """Raised when a worker control-plane API call fails."""


class ControlPlaneClient:
    """Pull-only TLS/mTLS HTTP client for SentinelCI workers (opens zero inbound ports)."""

    def __init__(
        self,
        base_url: str | None = None,
        worker_token: str | None = None,
        client_cert: tuple[str, str] | None = None,
        ca_bundle: str | bool = True,
        session: requests.Session | None = None,
        timeout_seconds: int = 15,
    ) -> None:
        self.base_url = (
            base_url or os.getenv("SENTINELCI_API_URL", "http://127.0.0.1:8000")
        ).rstrip("/")
        self.worker_token = (
            worker_token or os.getenv("SENTINELCI_WORKER_TOKEN", "")
        ).strip()
        if not self.worker_token:
            raise ValueError("worker_token / SENTINELCI_WORKER_TOKEN is required.")

        self.client_cert = client_cert
        self.ca_bundle = ca_bundle
        self.timeout_seconds = timeout_seconds
        self._session = session or requests.Session()

    def _headers(self, trace_id: str | None = None) -> dict[str, str]:
        _tid, traceparent = build_traceparent(trace_id)
        return {
            "X-Worker-Token": self.worker_token,
            "Content-Type": "application/json",
            "X-Request-ID": uuid.uuid4().hex[:12],
            "traceparent": traceparent,
        }

    def _post(self, path: str, payload: dict[str, Any] | None = None) -> Any:
        url = f"{self.base_url}{path}"
        kwargs: dict[str, Any] = {
            "headers": self._headers(),
            "json": payload,
            "timeout": self.timeout_seconds,
        }
        if self.client_cert is not None:
            kwargs["cert"] = self.client_cert
        if isinstance(self._session, requests.Session):
            kwargs["verify"] = self.ca_bundle

        try:
            resp = self._session.post(url, **kwargs)
        except requests.RequestException as exc:
            raise ControlPlaneError(f"POST {path} failed: {exc}") from exc

        if resp.status_code >= 400:
            raise ControlPlaneError(
                f"POST {path} returned HTTP {resp.status_code}: {resp.text[:300]}"
            )
        if not resp.content:
            return None
        return resp.json()

    def claim_job(
        self,
        worker_id: str,
        lease_seconds: int = 60,
        max_concurrent_per_project: int = 4,
    ) -> dict[str, Any] | None:
        return self._post(
            "/api/v1/worker/jobs/claim",
            {
                "worker_id": worker_id,
                "lease_seconds": lease_seconds,
                "max_concurrent_per_project": max_concurrent_per_project,
            },
        )

    def heartbeat_job(
        self,
        job_id: str,
        worker_id: str,
        lease_seconds: int = 60,
    ) -> dict[str, Any]:
        return self._post(
            f"/api/v1/worker/jobs/{job_id}/heartbeat",
            {"worker_id": worker_id, "lease_seconds": lease_seconds},
        )

    def send_step_logs(self, step_id: str, content: str) -> dict[str, Any]:
        return self._post(
            f"/api/v1/worker/steps/{step_id}/logs",
            {"content": content},
        )

    def finalize_step_logs(self, step_id: str) -> dict[str, Any]:
        return self._post(f"/api/v1/worker/steps/{step_id}/finalize")

    def complete_job(
        self,
        job_id: str,
        worker_id: str,
        outcome: str,
    ) -> dict[str, Any]:
        return self._post(
            f"/api/v1/worker/jobs/{job_id}/complete",
            {"worker_id": worker_id, "outcome": outcome},
        )

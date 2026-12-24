import logging
import os
import signal
import socket
import tempfile
import threading
from pathlib import Path
from typing import Any

from worker.client import ControlPlaneClient, ControlPlaneError
from worker.observability import configure_worker_logging
from worker.redactor import SecretRedactor
from worker.sandbox.driver import ContainerSandboxDriver, SandboxDriver

logger = logging.getLogger("sentinelci.worker")


class WorkerAgent:
    """Stateless pull-only worker agent with lease heartbeats and graceful SIGTERM drain."""

    def __init__(
        self,
        client: ControlPlaneClient,
        sandbox: SandboxDriver | None = None,
        worker_id: str | None = None,
        lease_seconds: int = 60,
        heartbeat_interval_seconds: float = 15.0,
        poll_interval_seconds: float = 1.0,
        max_concurrent_per_project: int = 4,
    ) -> None:
        self.client = client
        self.sandbox = sandbox or ContainerSandboxDriver()
        self.worker_id = (
            worker_id
            or os.getenv("SENTINELCI_WORKER_ID")
            or f"worker-{socket.gethostname()}-{os.getpid()}"
        )
        self.lease_seconds = lease_seconds
        self.heartbeat_interval_seconds = heartbeat_interval_seconds
        self.poll_interval_seconds = poll_interval_seconds
        self.max_concurrent_per_project = max_concurrent_per_project
        self._stop_event = threading.Event()
        self._active_job_id: str | None = None
        self.completed_jobs: int = 0

    def request_drain(self) -> None:
        """Signal the worker to finish any in-flight job and stop claiming new work."""
        logger.info(
            "Worker %s received drain request (active_job=%s)",
            self.worker_id,
            self._active_job_id,
        )
        self._stop_event.set()

    def install_signal_handlers(self) -> None:
        def _handle(signum, _frame):
            logger.info("Worker %s caught signal %s; draining.", self.worker_id, signum)
            self.request_drain()

        for sig_name in ("SIGTERM", "SIGINT"):
            sig = getattr(signal, sig_name, None)
            if sig is not None:
                try:
                    signal.signal(sig, _handle)
                except ValueError:
                    # signal.signal only works from main thread.
                    pass

    def _run_heartbeat_loop(
        self,
        job_id: str,
        done_event: threading.Event,
    ) -> None:
        while not done_event.wait(timeout=self.heartbeat_interval_seconds):
            try:
                self.client.heartbeat_job(
                    job_id=job_id,
                    worker_id=self.worker_id,
                    lease_seconds=self.lease_seconds,
                )
            except ControlPlaneError as exc:
                logger.warning(
                    "Heartbeat failed for job %s on worker %s: %s",
                    job_id,
                    self.worker_id,
                    exc,
                )
                return

    def execute_job(
        self,
        job: dict[str, Any],
        secrets: dict[str, str] | None = None,
    ) -> str:
        job_id = str(job["id"])
        image = str(job.get("image") or "python:3.11-slim")
        steps = sorted(
            job.get("steps") or [],
            key=lambda s: int(s.get("step_index", 0)),
        )
        redactor = SecretRedactor((secrets or {}).values())
        self._active_job_id = job_id

        hb_done = threading.Event()
        hb_thread = threading.Thread(
            target=self._run_heartbeat_loop,
            args=(job_id, hb_done),
            daemon=True,
        )
        hb_thread.start()

        outcome = "passed"
        try:
            with tempfile.TemporaryDirectory(prefix="sentinelci-job-") as ws:
                workspace_path = Path(ws)
                for step in steps:
                    step_id = str(step["id"])
                    command = str(step.get("command") or "")
                    timeout_sec = int(step.get("timeout_seconds") or 600)
                    step_res = self.sandbox.execute_step(
                        image=image,
                        command=command,
                        workspace_dir=workspace_path,
                        env=secrets or {},
                        timeout_seconds=timeout_sec,
                    )
                    output_text = redactor.redact(
                        step_res.stdout + step_res.stderr
                    )
                    if output_text:
                        self.client.send_step_logs(step_id, output_text)
                    self.client.finalize_step_logs(step_id)

                    if step_res.timed_out:
                        outcome = "timed_out"
                        break
                    if step_res.exit_code != 0:
                        outcome = "failed"
                        break
        except Exception as exc:
            logger.exception("Unhandled sandbox error in job %s: %s", job_id, exc)
            outcome = "failed"
        finally:
            hb_done.set()
            hb_thread.join(timeout=2.0)
            self._active_job_id = None

        self.client.complete_job(
            job_id=job_id,
            worker_id=self.worker_id,
            outcome=outcome,
        )
        self.completed_jobs += 1
        return outcome

    def run_once(self) -> str | None:
        if self._stop_event.is_set():
            return None
        job = self.client.claim_job(
            worker_id=self.worker_id,
            lease_seconds=self.lease_seconds,
            max_concurrent_per_project=self.max_concurrent_per_project,
        )
        if job is None:
            return None
        return self.execute_job(job)

    def run_forever(self, max_jobs: int | None = None) -> int:
        self.install_signal_handlers()
        while not self._stop_event.is_set():
            if max_jobs is not None and self.completed_jobs >= max_jobs:
                break
            try:
                outcome = self.run_once()
            except ControlPlaneError as exc:
                logger.warning("Worker %s poll error: %s", self.worker_id, exc)
                outcome = None
            if outcome is None:
                self._stop_event.wait(timeout=self.poll_interval_seconds)
        return self.completed_jobs


def main() -> int:  # pragma: no cover - daemon CLI entrypoint
    configure_worker_logging()
    cert_path = os.getenv("SENTINELCI_WORKER_CERT", "").strip()
    key_path = os.getenv("SENTINELCI_WORKER_KEY", "").strip()
    ca_path = os.getenv("SENTINELCI_CA_BUNDLE", "").strip()
    client = ControlPlaneClient(
        client_cert=(cert_path, key_path) if cert_path and key_path else None,
        ca_bundle=ca_path if ca_path else True,
    )
    agent = WorkerAgent(client=client)
    agent.run_forever()
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

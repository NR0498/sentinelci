import os
import sys
import time
from pathlib import Path

import requests


def resolve_proof_path(argv: list[str]) -> Path:
    if len(argv) > 1:
        return Path(argv[1])
    for candidate in ("final-report.txt", "final-report-pass.txt"):
        path = Path(candidate)
        if path.exists():
            return path
    return Path("final-report.txt")


def wait_for_ready(base_url: str, timeout_seconds: int = 45) -> None:
    deadline = time.monotonic() + timeout_seconds
    last_error = "Service did not respond"
    while time.monotonic() < deadline:
        try:
            health = requests.get(f"{base_url}/health", timeout=5)
            status = requests.get(f"{base_url}/api/aws/status", timeout=5)
            if (
                health.status_code == 200
                and health.json().get("status") == "healthy"
                and status.status_code == 200
                and status.json().get("connected") is True
            ):
                return
            last_error = (
                f"health={health.status_code} {health.text}; "
                f"aws={status.status_code} {status.text}"
            )
        except requests.RequestException as exc:
            last_error = str(exc)
        time.sleep(2)
    raise RuntimeError(
        f"SentinelCI stack at {base_url} was not ready within {timeout_seconds}s: "
        f"{last_error}"
    )


def main() -> int:
    base_url = os.getenv("SENTINELCI_URL", "http://127.0.0.1:8080").rstrip("/")
    proof_path = resolve_proof_path(sys.argv)
    if not proof_path.exists():
        print(f"Proof file not found: {proof_path}")
        return 1

    wait_for_ready(base_url)

    with proof_path.open("rb") as proof_file:
        upload = requests.post(
            f"{base_url}/api/artifacts/upload",
            files={"file": (proof_path.name, proof_file, "text/plain")},
            timeout=30,
        )
    upload.raise_for_status()
    upload_data = upload.json()

    time.sleep(1)
    artifacts = requests.get(f"{base_url}/api/artifacts", timeout=15)
    artifacts.raise_for_status()
    notifications = requests.get(
        f"{base_url}/api/notifications",
        timeout=15,
    )
    notifications.raise_for_status()

    artifact_found = any(
        item["key"] == upload_data["key"]
        for item in artifacts.json()["artifacts"]
    )
    notification_found = any(
        item["message_id"] == upload_data["message_id"]
        for item in notifications.json()["notifications"]
    )
    if not artifact_found:
        raise RuntimeError("Uploaded object was not returned by the S3 API.")
    if not notification_found:
        raise RuntimeError("SNS event did not reach the SQS verification queue.")

    print("SentinelCI LocalStack proof passed.")
    print(f"Proof file: {proof_path}")
    print(f"S3 URI: {upload_data['s3_uri']}")
    print(f"SNS message ID: {upload_data['message_id']}")
    print("Event: artifact.uploaded")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

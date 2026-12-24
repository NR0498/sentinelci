from io import BytesIO
from pathlib import Path

from fastapi.testclient import TestClient

from app.artifact_analysis import analyze_artifact
from app.aws_service import ArtifactTooLargeError
from app.main import app, aws_service

client = TestClient(app)
REPO_ROOT = Path(__file__).resolve().parent.parent


def test_home():
    response = client.get("/")
    assert response.status_code == 200
    assert response.json() == {"message": "SentinelCI is running"}


def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "healthy"}


def test_legacy_stub_user_endpoint_removed():
    response = client.get("/users/7")
    assert response.status_code == 404


def test_aws_status(monkeypatch):
    monkeypatch.setattr(
        aws_service,
        "status",
        lambda: {"connected": True, "bucket": "sentinelci-artifacts"},
    )
    response = client.get("/api/aws/status")
    assert response.status_code == 200
    assert response.json()["connected"] is True


def test_upload_artifact_publishes_notification(monkeypatch):
    expected = {
        "event": "artifact.uploaded",
        "s3_uri": "s3://sentinelci-artifacts/uploads/proof.txt",
        "message_id": "message-123",
    }
    monkeypatch.setattr(aws_service, "upload", lambda *_args: expected)

    response = client.post(
        "/api/artifacts/upload",
        files={"file": ("proof.txt", b"working proof", "text/plain")},
    )

    assert response.status_code == 200
    assert response.json() == expected


def test_upload_artifact_rejects_oversized_payload(monkeypatch):
    def _reject(*_args):
        raise ArtifactTooLargeError("Artifact exceeds maximum allowed size.")

    monkeypatch.setattr(aws_service, "upload", _reject)

    response = client.post(
        "/api/artifacts/upload",
        files={"file": ("huge.txt", b"x" * 64, "text/plain")},
    )
    assert response.status_code == 413


def test_aws_service_read_bounded_enforces_limit(monkeypatch):
    monkeypatch.setattr(aws_service, "max_upload_bytes", 16)
    assert aws_service._read_bounded(BytesIO(b"0123456789abcdef")) == b"0123456789abcdef"
    try:
        aws_service._read_bounded(BytesIO(b"0123456789abcdefX"))
        raise AssertionError("Expected ArtifactTooLargeError")
    except ArtifactTooLargeError:
        pass


def test_list_artifacts(monkeypatch):
    monkeypatch.setattr(
        aws_service,
        "list_artifacts",
        lambda: [{"key": "uploads/proof.txt", "size": 13}],
    )
    response = client.get("/api/artifacts")
    assert response.status_code == 200
    assert response.json()["artifacts"][0]["key"] == "uploads/proof.txt"


def test_list_notifications(monkeypatch):
    monkeypatch.setattr(
        aws_service,
        "receive_notifications",
        lambda: [{"payload": {"event": "artifact.uploaded"}}],
    )
    response = client.get("/api/notifications")
    assert response.status_code == 200
    assert response.json()["notifications"][0]["payload"]["event"] == (
        "artifact.uploaded"
    )


def test_analyze_trivy_failure():
    analysis = analyze_artifact(
        b'{"Results":[{"Vulnerabilities":['
        b'{"VulnerabilityID":"CVE-1","PkgName":"a","Severity":"CRITICAL"},'
        b'{"VulnerabilityID":"CVE-2","PkgName":"b","Severity":"HIGH"}]}]}',
        "trivy.json",
        "application/json",
    )
    assert analysis["status"] == "FAIL"
    assert analysis["score"] == 70
    assert analysis["vulnerabilities"]["critical"] == 1
    assert analysis["vulnerabilities"]["high"] == 1


def test_analyze_text_report():
    analysis = analyze_artifact(
        b"Status: FAIL\nSecurity score: 72/100\n"
        b"Critical: 1\nHigh: 3\nMedium: 4\nLow: 2\n",
        "report.txt",
        "text/plain",
    )
    assert analysis["status"] == "FAIL"
    assert analysis["score"] == 36
    assert analysis["vulnerabilities"] == {
        "critical": 1,
        "high": 3,
        "medium": 4,
        "low": 2,
    }


def test_analyze_sample_proof_artifacts():
    pass_text = (
        REPO_ROOT / "proof" / "test-artifacts" / "sample-security-report.txt"
    ).read_bytes()
    fail_text = (
        REPO_ROOT / "proof" / "test-artifacts" / "sample-failing-report.txt"
    ).read_bytes()
    pass_json = (
        REPO_ROOT / "proof" / "test-artifacts" / "sample-scan-result.json"
    ).read_bytes()

    res_pass = analyze_artifact(pass_text, "sample-security-report.txt", "text/plain")
    res_fail = analyze_artifact(fail_text, "sample-failing-report.txt", "text/plain")
    res_json = analyze_artifact(pass_json, "sample-scan-result.json", "application/json")

    assert res_pass["status"] == "PASS" and res_pass["score"] == 100
    assert res_fail["status"] == "FAIL" and res_fail["score"] == 36
    assert res_json["status"] == "PASS" and res_json["score"] == 100


def test_unrecognized_file_requires_review():
    analysis = analyze_artifact(
        b"\x89PNG",
        "screenshot.png",
        "image/png",
    )
    assert analysis["status"] == "REVIEW"
    assert analysis["score"] is None


def test_substring_bypass_and_malformed_inputs_require_review():
    adversarial_cases = [
        (b"Please follow the workflow below", "notes.txt", "text/plain"),
        (b"Critical: -5\nHigh: 0\n", "neg.txt", "text/plain"),
        (b"High: invalid\n", "bad.txt", "text/plain"),
        (b"", "empty.txt", "text/plain"),
        (b"Critical: 0\x00binary", "disguised.txt", "text/plain"),
        (b'{"Results": "not-a-list"}', "bad-trivy.json", "application/json"),
        (
            b'{"vulnerabilities": {"critical": -1, "high": 0}}',
            "neg-json.json",
            "application/json",
        ),
        (
            b'{"vulnerabilities": {"critical": true}}',
            "bool-json.json",
            "application/json",
        ),
        (b'{"vulnerabilities": {}}', "empty-json.json", "application/json"),
    ]
    for content, filename, content_type in adversarial_cases:
        result = analyze_artifact(content, filename, content_type)
        assert result["status"] == "REVIEW", f"Expected REVIEW for {filename}: {result}"
        assert result["score"] is None, f"Expected None score for {filename}: {result}"

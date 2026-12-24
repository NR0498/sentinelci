import json
from argparse import Namespace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.db.base import utc_now
from app.db.session import init_db, reset_db_engine
from app.main import app, rate_limiter
from scripts.build_pipeline_result import build_result
from sentinelci_core.gate import PolicyConfig, evaluate_gate
from sentinelci_core.normalizer import (
    ScannerLoadResult,
    build_sarif_report,
    deduplicate_findings,
    load_gitleaks_report,
    load_sarif_report,
    load_trivy_report,
)
from worker.scanners.drivers import (
    GitleaksScanner,
    PipAuditScanner,
    SemgrepScanner,
    TrivyConfigScanner,
    TrivyFsScanner,
    TrivyImageScanner,
    UnifiedScannerRunner,
)
from worker.scanners.sbom import (
    AttestationError,
    AttestationSigner,
    CosignSigner,
    compute_file_sha256,
    generate_cyclonedx_sbom,
    validate_cyclonedx_sbom,
    verify_file_sha256,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
BENCH_DIR = REPO_ROOT / "tests" / "scanner_benchmarks"


def test_multi_scanner_benchmark_full_5_category_recall_and_secret_scrubbing(
    tmp_path: Path,
    monkeypatch,
):
    pip_audit_path = tmp_path / "pip-audit.json"
    pip_audit_path.write_text(
        json.dumps(
            {
                "dependencies": [
                    {
                        "name": "urllib3",
                        "version": "1.26.4",
                        "vulns": [
                            {
                                "id": "PYSEC-2021-108",
                                "aliases": ["CVE-2021-33503"],
                                "fix_versions": ["1.26.5"],
                                "description": "Duplicate of Trivy urllib3 CVE",
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    cov_path = tmp_path / "coverage.xml"
    cov_path.write_text('<coverage line-rate="0.91"></coverage>', encoding="utf-8")

    monkeypatch.setenv("TEST_STATUS", "passed")
    monkeypatch.setenv("LINT_STATUS", "passed")

    result = build_result(
        Namespace(
            trivy=str(BENCH_DIR / "trivy-multi-layer.json"),
            pip_audit=str(pip_audit_path),
            sast=str(BENCH_DIR / "semgrep-sast.sarif"),
            secrets=str(BENCH_DIR / "gitleaks-secrets.json"),
            iac="",
            waivers="",
            coverage=str(cov_path),
            min_coverage=80.0,
            allow_unknown=False,
            block_unfixed=False,
            sbom="sbom.json",
        )
    )

    assert result["schema_version"] == 2
    sec = result["security"]
    assert sec["gate"]["passed"] is False
    # Exact 5-category recall: 2 SAST (SQLi + CMDi), 1 SCA (deduped urllib3),
    # 1 Container OS (openssl), 1 Secrets (gitleaks), 1 IaC (DS002; PASS DS026 excluded).
    assert sec["category_counts"] == {
        "sast": 2,
        "sca": 1,
        "container": 1,
        "secrets": 1,
        "iac": 1,
        "unknown": 0,
    }
    assert sec["total_findings"] == 6

    # Raw secret material from Gitleaks MUST NEVER leak into normalized JSON or SARIF!
    serialized = json.dumps(result)
    assert "SYNTHETIC_FAKE_TOKEN_NEVER_ECHO_THIS_VALUE_12345" not in serialized

    sarif = build_sarif_report(sec["findings"])
    sarif_text = json.dumps(sarif)
    assert "SYNTHETIC_FAKE_TOKEN_NEVER_ECHO_THIS_VALUE_12345" not in sarif_text
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 6
    assert "external/cwe/cwe-89" in sarif_text


def test_policy_gate_active_expired_waivers_coverage_floor_and_secret_zero_tolerance():
    trivy = load_trivy_report(BENCH_DIR / "trivy-multi-layer.json")
    sast = load_sarif_report(BENCH_DIR / "semgrep-sast.sarif")
    secrets = load_gitleaks_report(BENCH_DIR / "gitleaks-secrets.json")
    assert trivy.ok and sast.ok and secrets.ok

    # Pick one single High finding to test waiver lifecycle cleanly.
    single_finding = [
        f for f in deduplicate_findings(trivy.findings) if f["id"] == "CVE-2021-33503"
    ]
    fp = single_finding[0]["fingerprint"]
    now = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)

    # 1. Active waiver allows build to pass.
    active_waiver = [
        {
            "fingerprint": fp,
            "reason": "Mitigated temporarily",
            "approved_by": "sec-admin",
            "expires_at": (now + timedelta(days=10)).isoformat(),
        }
    ]
    passed_res = evaluate_gate(
        findings=single_finding,
        scanner_results=[ScannerLoadResult(scanner="trivy", status="ok")],
        coverage_percent=88.0,
        policy=PolicyConfig(min_coverage_percent=80.0, mandatory_scanners=["trivy"]),
        waivers=active_waiver,
        now=now,
    )
    assert passed_res["passed"] is True
    assert passed_res["waived_count"] == 1
    assert passed_res["score"] == 100

    # 2. Expired waiver automatically resumes blocking!
    expired_res = evaluate_gate(
        findings=single_finding,
        scanner_results=[ScannerLoadResult(scanner="trivy", status="ok")],
        coverage_percent=88.0,
        policy=PolicyConfig(min_coverage_percent=80.0, mandatory_scanners=["trivy"]),
        waivers=active_waiver,
        now=now + timedelta(days=11),
    )
    assert expired_res["passed"] is False
    assert expired_res["waived_count"] == 0
    assert expired_res["score"] == 90

    # 3. Missing mandatory scanner fails closed even with active waivers.
    missing_mandatory = evaluate_gate(
        findings=single_finding,
        scanner_results=[ScannerLoadResult(scanner="trivy", status="ok")],
        policy=PolicyConfig(mandatory_scanners=["trivy", "semgrep"]),
        waivers=active_waiver,
        now=now,
    )
    assert missing_mandatory["passed"] is False
    assert missing_mandatory["score"] == 0

    # 4. Coverage floor violation blocks gate even with 0 vulnerabilities.
    low_cov = evaluate_gate(
        findings=[],
        scanner_results=[ScannerLoadResult(scanner="trivy", status="ok")],
        coverage_percent=65.0,
        policy=PolicyConfig(min_coverage_percent=80.0),
        now=now,
    )
    assert low_cov["passed"] is False
    assert any("Coverage 65.0%" in r for r in low_cov["reasons"])

    # 5. Secret findings CANNOT be waived under default zero-tolerance policy.
    secret_fp = secrets.findings[0]["fingerprint"]
    secret_waiver_attempt = evaluate_gate(
        findings=secrets.findings,
        scanner_results=[ScannerLoadResult(scanner="gitleaks", status="ok")],
        policy=PolicyConfig(allow_secret_waivers=False),
        waivers=[
            {
                "fingerprint": secret_fp,
                "reason": "Trying to waive secret",
                "approved_by": "dev",
                "expires_at": (now + timedelta(days=5)).isoformat(),
            }
        ],
        now=now,
    )
    assert secret_waiver_attempt["passed"] is False
    assert secret_waiver_attempt["waived_count"] == 0


def test_waiver_revocation_api_reblocks_next_run(tmp_path: Path, monkeypatch):
    db_url = f"sqlite:///{(tmp_path / 'waiver_revoke.db').as_posix()}"
    monkeypatch.setenv("DATABASE_URL", db_url)
    reset_db_engine(db_url)
    init_db()
    rate_limiter.reset()

    with TestClient(app) as client:
        reg = client.post(
            "/api/v1/auth/register",
            json={"email": "sec@acme.test", "display_name": "Sec Admin"},
        ).json()
        client.headers["Authorization"] = f"Bearer {reg['access_token']}"

        org_id = client.post(
            "/api/v1/organizations", json={"name": "SecOrg", "slug": "sec-org"}
        ).json()["id"]
        proj_id = client.post(
            "/api/v1/projects",
            json={
                "organization_id": org_id,
                "name": "App",
                "slug": "app",
                "repository_full_name": "sec-org/app",
            },
        ).json()["id"]

        vuln = {
            "advisory_id": "CVE-2026-8888",
            "category": "sca",
            "severity": "high",
            "package_name": "urllib3",
            "fix_available": True,
        }
        client.post(
            f"/api/v1/projects/{proj_id}/runs",
            json={
                "branch": "main",
                "tests_status": "passed",
                "lint_status": "passed",
                "evidence_complete": True,
                "findings": [vuln],
            },
        )
        finding_id = client.get(
            f"/api/v1/projects/{proj_id}/findings"
        ).json()["items"][0]["id"]

        waiver_id = client.post(
            f"/api/v1/findings/{finding_id}/waivers",
            json={
                "approved_by": "sec@acme.test",
                "reason": "Short term exception",
                "expires_at": (utc_now() + timedelta(days=7)).isoformat(),
            },
        ).json()["id"]

        # Revoke waiver -> next run blocks again!
        rev = client.post(f"/api/v1/waivers/{waiver_id}/revoke")
        assert rev.status_code == 200
        assert rev.json()["revoked_at"] is not None

        next_run = client.post(
            f"/api/v1/projects/{proj_id}/runs",
            json={
                "branch": "main",
                "tests_status": "passed",
                "lint_status": "passed",
                "evidence_complete": True,
                "findings": [vuln],
            },
        ).json()
        assert next_run["gate_passed"] is False
        assert next_run["status"] == "failed"

    reset_db_engine("sqlite:///:memory:")


def test_scanner_driver_commands_and_fail_closed_missing_binary(tmp_path: Path):
    out = tmp_path / "out.json"
    assert TrivyImageScanner().build_command("app:v1", out)[:3] == ["trivy", "image", "--format"]
    assert TrivyFsScanner().build_command(".", out)[:3] == ["trivy", "fs", "--format"]
    assert TrivyConfigScanner().build_command(".", out)[:3] == ["trivy", "config", "--format"]
    assert SemgrepScanner().build_command(".", out)[:2] == ["semgrep", "scan"]
    assert GitleaksScanner().build_command(".", out)[:2] == ["gitleaks", "detect"]
    assert "pip_audit" in PipAuditScanner().build_command("requirements/base.txt", out)

    class _MissingBinaryDriver(SemgrepScanner):
        name = "missing-scanner"

        def build_command(self, target: str, output_path: Path) -> list[str]:
            return ["nonexistent-scanner-binary-xyz", target, str(output_path)]

    runner = UnifiedScannerRunner([(_MissingBinaryDriver(), ".")])
    res = runner.run_all(output_dir=tmp_path / "scans")
    assert res["scanner_results"][0].ok is False
    assert res["scanner_results"][0].status == "error"


def test_cyclonedx_sbom_sha256_and_cryptographic_attestation_tamper_detection(
    tmp_path: Path,
):
    sbom = generate_cyclonedx_sbom(
        component_name="sentinelci-app",
        component_version="v1.2.0",
        image_digest="sha256:" + ("a" * 64),
        requirements_path=REPO_ROOT / "requirements" / "base.txt",
        trivy_report_path=BENCH_DIR / "trivy-multi-layer.json",
    )
    errors = validate_cyclonedx_sbom(sbom)
    assert errors == []
    purls = {c["purl"] for c in sbom["components"]}
    assert "pkg:pypi/fastapi@0.135.3" in purls
    assert "pkg:deb/openssl@3.0.11-1~deb12u2" in purls

    sbom_file = tmp_path / "sbom.cdx.json"
    sbom_file.write_text(json.dumps(sbom, indent=2), encoding="utf-8")
    sbom_sha = compute_file_sha256(sbom_file)
    assert verify_file_sha256(sbom_file, sbom_sha) is True

    # Sign in-toto provenance attestation and verify.
    signer = AttestationSigner()
    pub_pem = signer.public_key_pem()
    envelope = signer.sign_statement(
        subject_name="sentinelci-app:v1.2.0",
        subject_sha256="a" * 64,
        sbom_sha256=sbom_sha,
        result_sha256="b" * 64,
        gate_passed=True,
    )
    verified = AttestationSigner.verify_envelope(
        envelope, pub_pem, expected_subject_sha256="a" * 64
    )
    assert verified["predicate"]["gate_passed"] is True
    assert verified["predicate"]["sbom_sha256"] == sbom_sha

    # Tampered signature or mismatched digest MUST fail verification!
    with pytest.raises(AttestationError):
        AttestationSigner.verify_envelope(
            envelope, pub_pem, expected_subject_sha256="c" * 64
        )
    tampered = dict(envelope)
    tampered["signature"] = "AAAA" + envelope["signature"][4:]
    with pytest.raises(AttestationError):
        AttestationSigner.verify_envelope(tampered, pub_pem)

    # 1-byte file tamper breaks SHA-256 verification.
    sbom_file.write_text(sbom_file.read_text(encoding="utf-8") + " ", encoding="utf-8")
    assert verify_file_sha256(sbom_file, sbom_sha) is False

    # Verify Cosign CLI command builders produce safe argv lists.
    ref = "ghcr.io/nr0498/sentinelci-app@sha256:" + ("a" * 64)
    assert CosignSigner.build_sign_command(ref) == ["cosign", "sign", "--yes", ref]
    assert "--type" in CosignSigner.build_attest_command(ref, sbom_file)
    assert CosignSigner.build_verify_command(
        ref,
        certificate_identity_regexp="https://github.com/NR0498/.*",
        certificate_oidc_issuer="https://token.actions.githubusercontent.com",
    )[:2] == ["cosign", "verify"]

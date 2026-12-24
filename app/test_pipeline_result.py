import json
from argparse import Namespace
from pathlib import Path

from scripts.build_pipeline_result import build_result
from scripts.discord_notify import build_payload


def test_trusted_result_combines_raw_scanner_evidence(
    tmp_path: Path,
    monkeypatch,
):
    trivy = tmp_path / "trivy.json"
    pip_audit = tmp_path / "pip-audit.json"
    coverage = tmp_path / "coverage.xml"
    trivy.write_text(
        json.dumps(
            {
                "Results": [
                    {
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-TEST-1",
                                "PkgName": "library-a",
                                "InstalledVersion": "1.0",
                                "FixedVersion": "1.1",
                                "Severity": "HIGH",
                                "Title": "Test vulnerability",
                            }
                        ]
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    pip_audit.write_text(
        json.dumps(
            {
                "dependencies": [
                    {
                        "name": "library-b",
                        "version": "2.0",
                        "vulns": [
                            {
                                "id": "PYSEC-TEST-2",
                                "severity": "HIGH",
                                "fix_versions": ["2.1"],
                                "description": "Dependency advisory",
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    coverage.write_text(
        '<coverage line-rate="0.82"></coverage>',
        encoding="utf-8",
    )
    monkeypatch.setenv("GITHUB_SHA", "123456789")
    monkeypatch.setenv("TEST_STATUS", "success")
    monkeypatch.setenv("LINT_STATUS", "success")
    args = Namespace(
        trivy=str(trivy),
        pip_audit=str(pip_audit),
        coverage=str(coverage),
    )

    result = build_result(args)

    assert result["security"]["status"] == "failed"
    assert result["security"]["score"] == 80
    assert result["security"]["counts"]["high"] == 2
    assert result["security"]["gate"]["passed"] is False
    assert result["quality"]["coverage_percent"] == 82.0
    assert result["quality"]["tests_status"] == "passed"
    assert result["quality"]["lint_status"] == "passed"
    assert result["run"]["commit"] == "1234567"


def test_fail_closed_when_scans_missing_or_tests_fail(
    tmp_path: Path,
    monkeypatch,
):
    monkeypatch.setenv("TEST_STATUS", "failure")
    monkeypatch.setenv("LINT_STATUS", "failure")
    args = Namespace(
        trivy=str(tmp_path / "missing-trivy.json"),
        pip_audit=str(tmp_path / "missing-pip-audit.json"),
        coverage=str(tmp_path / "missing-coverage.xml"),
    )

    result = build_result(args)

    assert result["run"]["status"] == "failed"
    assert result["security"]["status"] == "failed"
    assert result["security"]["score"] == 0
    assert result["security"]["evidence_complete"] is False
    assert result["security"]["gate"]["passed"] is False
    assert len(result["security"]["gate"]["reasons"]) >= 4


def test_fail_closed_when_tests_fail_with_clean_scans(
    tmp_path: Path,
    monkeypatch,
):
    trivy = tmp_path / "trivy.json"
    pip_audit = tmp_path / "pip-audit.json"
    coverage = tmp_path / "coverage.xml"
    trivy.write_text('{"Results": [{"Vulnerabilities": []}]}', encoding="utf-8")
    pip_audit.write_text('{"dependencies": []}', encoding="utf-8")
    coverage.write_text('<coverage line-rate="0.90"></coverage>', encoding="utf-8")

    monkeypatch.setenv("TEST_STATUS", "failure")
    monkeypatch.setenv("LINT_STATUS", "success")
    args = Namespace(
        trivy=str(trivy),
        pip_audit=str(pip_audit),
        coverage=str(coverage),
    )

    result = build_result(args)

    assert result["run"]["status"] == "failed"
    assert result["security"]["gate"]["passed"] is False
    assert any("Test stage did not pass" in r for r in result["security"]["gate"]["reasons"])


def test_alias_deduplication_prevents_double_counting(
    tmp_path: Path,
    monkeypatch,
):
    trivy = tmp_path / "trivy.json"
    pip_audit = tmp_path / "pip-audit.json"
    coverage = tmp_path / "coverage.xml"
    trivy.write_text(
        json.dumps(
            {
                "Results": [
                    {
                        "Target": "Python",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2021-33503",
                                "PkgName": "urllib3",
                                "InstalledVersion": "1.26.4",
                                "FixedVersion": "1.26.5",
                                "Severity": "HIGH",
                                "Title": "urllib3 ReDoS",
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    pip_audit.write_text(
        json.dumps(
            {
                "dependencies": [
                    {
                        "name": "urllib3",
                        "version": "1.26.4",
                        "vulns": [
                            {
                                "id": "PYSEC-2021-108",
                                "aliases": ["CVE-2021-33503", "GHSA-q2x7-8rv6-6q7h"],
                                "fix_versions": ["1.26.5"],
                                "description": "urllib3 advisory",
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    coverage.write_text('<coverage line-rate="0.80"></coverage>', encoding="utf-8")
    monkeypatch.setenv("TEST_STATUS", "passed")
    monkeypatch.setenv("LINT_STATUS", "passed")

    result = build_result(
        Namespace(
            trivy=str(trivy),
            pip_audit=str(pip_audit),
            coverage=str(coverage),
        )
    )

    assert result["security"]["total_findings"] == 1
    assert result["security"]["counts"]["high"] == 1
    assert result["security"]["unknown_count"] == 0
    assert result["security"]["score"] == 90
    finding = result["security"]["findings"][0]
    assert finding["id"] == "CVE-2021-33503"
    assert "Trivy" in finding["source"] and "pip-audit" in finding["source"]


def test_unrated_pip_audit_finding_marked_unknown_and_blocks_fail_closed(
    tmp_path: Path,
    monkeypatch,
):
    trivy = tmp_path / "trivy.json"
    pip_audit = tmp_path / "pip-audit.json"
    coverage = tmp_path / "coverage.xml"
    trivy.write_text('{"Results": []}', encoding="utf-8")
    pip_audit.write_text(
        json.dumps(
            {
                "dependencies": [
                    {
                        "name": "example-pkg",
                        "version": "1.0.0",
                        "vulns": [
                            {
                                "id": "PYSEC-2026-999",
                                "fix_versions": ["1.0.1"],
                                "description": "Unrated advisory",
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    coverage.write_text('<coverage line-rate="0.80"></coverage>', encoding="utf-8")
    monkeypatch.setenv("TEST_STATUS", "passed")
    monkeypatch.setenv("LINT_STATUS", "passed")

    result = build_result(
        Namespace(
            trivy=str(trivy),
            pip_audit=str(pip_audit),
            coverage=str(coverage),
            allow_unknown=False,
            block_unfixed=False,
        )
    )
    assert result["security"]["counts"]["high"] == 0
    assert result["security"]["unknown_count"] == 1
    assert result["security"]["gate"]["passed"] is False

    permissive = build_result(
        Namespace(
            trivy=str(trivy),
            pip_audit=str(pip_audit),
            coverage=str(coverage),
            allow_unknown=True,
            block_unfixed=False,
        )
    )
    assert permissive["security"]["gate"]["passed"] is True


def test_discord_payload_uses_trusted_result():
    result = {
        "generated_at": "2026-06-19T00:00:00+00:00",
        "project": {"name": "SentinelCI"},
        "run": {
            "branch": "main",
            "commit": "abc1234",
            "actor": "developer",
            "url": "https://github.com/example/actions/runs/1",
        },
        "quality": {
            "coverage_percent": 82,
            "tests_status": "passed",
            "lint_status": "passed",
        },
        "security": {
            "status": "failed",
            "score": 90,
            "counts": {"critical": 0, "high": 1},
            "findings": [
                {
                    "id": "CVE-TEST",
                    "package": "library",
                    "installed_version": "1.0",
                    "fixed_version": "1.1",
                }
            ],
        },
    }

    payload = build_payload(result)

    assert payload["embeds"][0]["title"] == "Pipeline FAILED: SentinelCI"
    assert "CVE-TEST" in payload["embeds"][0]["fields"][3]["value"]

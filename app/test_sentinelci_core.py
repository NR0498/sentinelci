import json
import re
from argparse import Namespace
from pathlib import Path

import pytest

import report as legacy_report
from app.artifact_analysis import analyze_artifact
from scripts.build_pipeline_result import build_result
from scripts.verify_localstack import resolve_proof_path
from sentinelci_core.normalizer import (
    build_sarif_report,
    format_findings_table,
)
from sentinelci_core.scoring import (
    sanitize_filename,
    validate_image_tag,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_scoring_parity_across_report_cli_normalizer_and_api(
    tmp_path: Path,
    monkeypatch,
):
    trivy_path = REPO_ROOT / "demo" / "trivy-vulnerable.json"
    pip_audit_path = REPO_ROOT / "demo" / "pip-audit-empty.json"
    coverage_path = tmp_path / "coverage.xml"
    coverage_path.write_text('<coverage line-rate="0.85"></coverage>', encoding="utf-8")

    # 1. report.py
    payload = legacy_report.load_report(trivy_path)
    report_text, passed = legacy_report.generate_report(payload, "PARITY TEST")
    assert passed is False
    assert "SECURITY SCORE  : 90/100" in report_text

    # 2. scripts/build_pipeline_result.py
    monkeypatch.setenv("TEST_STATUS", "passed")
    monkeypatch.setenv("LINT_STATUS", "passed")
    pipeline_result = build_result(
        Namespace(
            trivy=str(trivy_path),
            pip_audit=str(pip_audit_path),
            coverage=str(coverage_path),
        )
    )
    assert pipeline_result["security"]["score"] == 90
    assert pipeline_result["security"]["status"] == "failed"

    # 3. app/artifact_analysis.py
    api_analysis = analyze_artifact(
        trivy_path.read_bytes(),
        "trivy-vulnerable.json",
        "application/json",
    )
    assert api_analysis["score"] == 90
    assert api_analysis["status"] == "FAIL"


def test_sarif_and_table_generation_from_normalized_findings():
    findings = [
        {
            "source": "Trivy",
            "id": "CVE-2021-33503",
            "package": "urllib3",
            "installed_version": "1.26.4",
            "fixed_version": "1.26.5",
            "fix_available": True,
            "severity": "high",
            "title": "urllib3 catastrophic backtracking",
            "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-33503",
            "action": "Upgrade urllib3 to 1.26.5 or later.",
            "target": "app/requirements-vulnerable.txt",
        }
    ]
    sarif = build_sarif_report(findings)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 1
    assert sarif["runs"][0]["results"][0]["ruleId"] == "CVE-2021-33503"
    assert sarif["runs"][0]["results"][0]["level"] == "error"

    table = format_findings_table(findings)
    assert "CVE-2021-33503" in table
    assert "urllib3" in table


def test_validate_image_tag_rejects_shell_injection():
    for valid in ("v1", "v2.3.4", "sha-abc1234", "release_2026.1"):
        assert validate_image_tag(valid) == valid

    for invalid in (
        "",
        "v1; id",
        'v1"; rm -rf / #',
        "$(whoami)",
        "tag|cat",
        "../escape",
        "-leading-dash",
        ".leading-dot",
        "a" * 65,
    ):
        with pytest.raises(ValueError):
            validate_image_tag(invalid)


def test_sanitize_filename_blocks_windows_and_posix_traversal():
    assert sanitize_filename("../../etc/passwd") == "passwd"
    assert sanitize_filename("..\\..\\windows\\evil.txt") == "evil.txt"
    assert sanitize_filename("my report (final)!.txt") == "my_report_final_.txt"
    assert sanitize_filename("...") == "artifact.bin"
    assert sanitize_filename("") == "artifact.bin"


def test_resolve_proof_path_falls_back_to_final_report(tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "final-report.txt").write_text("ok", encoding="utf-8")
    assert resolve_proof_path(["verify_localstack.py"]) == Path("final-report.txt")
    assert resolve_proof_path(["verify_localstack.py", "custom.txt"]) == Path("custom.txt")


def test_ci_workflow_is_sha_pinned_and_injection_safe():
    ci_text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")

    # Every `uses:` action must be pinned to a full 40-char lowercase hex commit SHA.
    uses_matches = re.findall(r"^\s*uses:\s*([^\s#]+)", ci_text, flags=re.MULTILINE)
    assert len(uses_matches) >= 5
    sha_pin_re = re.compile(r"^[^@]+@[0-9a-f]{40}$")
    for ref in uses_matches:
        assert sha_pin_re.match(ref), f"Unpinned GitHub Action reference: {ref}"

    # Ensure workflow inputs are never interpolated directly inside a `run:` script.
    in_run_block = False
    run_indent = 0
    for line in ci_text.splitlines():
        stripped = line.lstrip()
        indent = len(line) - len(stripped)
        if re.match(r"run:\s*(\||>|-|$)", stripped):
            in_run_block = True
            run_indent = indent
            assert "github.event.inputs." not in stripped
            continue
        if in_run_block:
            if stripped and indent <= run_indent:
                in_run_block = False
            else:
                assert "github.event.inputs." not in line, (
                    f"Direct input interpolation in run block: {line}"
                )


def test_requirements_base_excludes_dev_tools():
    base_reqs = (REPO_ROOT / "requirements" / "base.txt").read_text(encoding="utf-8")
    for dev_pkg in ("pytest", "pytest-cov", "flake8", "pip-audit"):
        assert dev_pkg not in base_reqs
    assert json.loads((REPO_ROOT / "demo" / "trivy-safe.json").read_text(encoding="utf-8"))

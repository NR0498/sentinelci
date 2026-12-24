"""Unit tests for report.py and CLI helper scripts (OBJ-030)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

import report as report_cli

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def test_report_cli_pass_fail_and_error_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    safe_trivy = tmp_path / "trivy-safe.json"
    safe_trivy.write_text(json.dumps({"Results": []}), encoding="utf-8")
    out_pass = tmp_path / "pass.txt"

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "report.py",
            "--input",
            str(safe_trivy),
            "--output",
            str(out_pass),
            "--label",
            "UNIT PASS",
            "--fail-on-vulns",
        ],
    )
    assert report_cli.main() == 0
    pass_text = out_pass.read_text(encoding="utf-8")
    assert "STATUS          : PASS" in pass_text
    assert "SECURITY SCORE  : 100/100" in pass_text

    vuln_trivy = tmp_path / "trivy-vuln.json"
    vuln_trivy.write_text(
        json.dumps(
            {
                "Results": [
                    {
                        "Target": "requirements.txt",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2025-9999",
                                "PkgName": "requests",
                                "InstalledVersion": "2.19.0",
                                "FixedVersion": "2.32.4",
                                "Severity": "CRITICAL",
                            },
                            {
                                "VulnerabilityID": "CVE-2025-8888",
                                "PkgName": "urllib3",
                                "InstalledVersion": "1.24.0",
                                "FixedVersion": "2.2.0",
                                "Severity": "HIGH",
                            },
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    out_fail = tmp_path / "fail.txt"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "report.py",
            "--input",
            str(vuln_trivy),
            "--output",
            str(out_fail),
            "--label",
            "UNIT FAIL",
            "--fail-on-vulns",
        ],
    )
    assert report_cli.main() == 1
    fail_text = out_fail.read_text(encoding="utf-8")
    assert "STATUS          : FAIL" in fail_text
    assert "CVE-2025-9999" in fail_text
    assert "Critical: 1" in fail_text
    assert "High    : 1" in fail_text

    # Missing file returns non-zero (fail-closed)
    monkeypatch.setattr(
        sys,
        "argv",
        ["report.py", "--input", str(tmp_path / "missing.json"), "--output", str(out_fail)],
    )
    assert report_cli.main() == 1

    # Malformed JSON returns non-zero (fail-closed)
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not-valid-json", encoding="utf-8")
    monkeypatch.setattr(
        sys,
        "argv",
        ["report.py", "--input", str(bad_json), "--output", str(out_fail)],
    )
    assert report_cli.main() == 1

    # Wrong top-level structure returns non-zero
    wrong_shape = tmp_path / "wrong.json"
    wrong_shape.write_text(json.dumps({"Results": "not-a-list"}), encoding="utf-8")
    monkeypatch.setattr(
        sys,
        "argv",
        ["report.py", "--input", str(wrong_shape), "--output", str(out_fail)],
    )
    assert report_cli.main() == 1


def test_discord_notify_cli_skips_when_unset_and_blocks_ssrf(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "discord_notify_mod", REPO_ROOT / "scripts" / "discord_notify.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    result_file = tmp_path / "result.json"
    result_file.write_text(
        json.dumps(
            {
                "generated_at": "2026-12-24T00:00:00Z",
                "project": {"name": "demo"},
                "run": {"branch": "main", "commit": "abc1234", "actor": "dev"},
                "quality": {
                    "coverage_percent": 90.0,
                    "tests_status": "passed",
                    "lint_status": "passed",
                },
                "security": {
                    "status": "passed",
                    "score": 100,
                    "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0},
                    "findings": [],
                },
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.delenv("DISCORD_WEBHOOK_URL", raising=False)
    monkeypatch.setattr(sys, "argv", ["discord_notify.py", "--result", str(result_file)])
    assert mod.main() == 0

    # SSRF URL rejected before any outbound HTTP call
    from app.services.notification_service import SSRFBlockedError

    monkeypatch.setenv("DISCORD_WEBHOOK_URL", "http://169.254.169.254/latest/meta-data/")
    with patch("requests.Session.post") as mock_post:
        with pytest.raises(SSRFBlockedError):
            mod.main()
        mock_post.assert_not_called()

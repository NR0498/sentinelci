import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Ensure repo root is importable when invoked directly as `python scripts/build_pipeline_result.py`.
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelci_core.gate import evaluate_gate  # noqa: E402
from sentinelci_core.normalizer import (  # noqa: E402
    build_sarif_report,
    deduplicate_findings,
    format_findings_table,
    load_pip_audit_report,
    load_trivy_report,
    parse_coverage,
)


def build_result(args: argparse.Namespace) -> dict[str, Any]:
    trivy_scan = load_trivy_report(Path(args.trivy))
    pip_audit_scan = load_pip_audit_report(Path(args.pip_audit))
    scanner_results = [trivy_scan, pip_audit_scan]

    findings = deduplicate_findings(trivy_scan.findings + pip_audit_scan.findings)
    coverage_percent, coverage_found = parse_coverage(Path(args.coverage))

    gate = evaluate_gate(
        findings=findings,
        scanner_results=scanner_results,
        tests_status=os.getenv("TEST_STATUS", "passed"),
        lint_status=os.getenv("LINT_STATUS", "passed"),
        block_on_unknown=not getattr(args, "allow_unknown", False),
        block_on_unfixed=getattr(args, "block_unfixed", False),
    )

    repository = os.getenv("GITHUB_REPOSITORY", "NR0498/sentinelci")
    run_id = os.getenv("GITHUB_RUN_ID", "local")
    server_url = os.getenv("GITHUB_SERVER_URL", "https://github.com")

    return {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "project": {
            "name": "SentinelCI",
            "repository": repository,
            "description": (
                "DevSecOps evidence platform for automated security, "
                "quality, artifact, and notification workflows."
            ),
        },
        "run": {
            "id": run_id,
            "number": os.getenv("GITHUB_RUN_NUMBER", "local"),
            "attempt": os.getenv("GITHUB_RUN_ATTEMPT", "1"),
            "event": os.getenv("GITHUB_EVENT_NAME", "local"),
            "branch": os.getenv("GITHUB_REF_NAME", "local"),
            "commit": os.getenv("GITHUB_SHA", "local")[:7],
            "actor": os.getenv("GITHUB_ACTOR", "local-user"),
            "url": (
                f"{server_url}/{repository}/actions/runs/{run_id}"
                if run_id != "local"
                else ""
            ),
            "status": gate["run_status"],
        },
        "quality": {
            "coverage_percent": coverage_percent,
            "coverage_available": coverage_found,
            "tests_status": gate["tests_status"],
            "lint_status": gate["lint_status"],
        },
        "security": {
            "status": gate["security_status"],
            "score": gate["score"],
            "counts": gate["counts"],
            "unknown_count": gate["unknown_count"],
            "fixable_counts": gate["fixable_counts"],
            "unfixed_counts": gate["unfixed_counts"],
            "evidence_complete": gate["evidence_complete"],
            "scanner_statuses": gate["scanner_statuses"],
            "total_findings": len(findings),
            "findings": findings,
            "gate": {
                "passed": gate["passed"],
                "policy": gate["policy"],
                "reasons": gate["reasons"],
            },
        },
        "delivery": {
            "image_tag": os.getenv("IMAGE_TAG", "local"),
            "artifact_name": os.getenv(
                "ARTIFACT_NAME",
                "sentinelci-pipeline-evidence",
            ),
            "discord_configured": bool(os.getenv("DISCORD_WEBHOOK_URL")),
        },
    }


def write_summary(result: dict[str, Any], path: Path) -> None:
    security = result["security"]
    run = result["run"]
    gate = security["gate"]
    lines = [
        "# SentinelCI pipeline result",
        "",
        f"- Pipeline status: **{run['status'].upper()}**",
        f"- Security status: **{security['status'].upper()}**",
        f"- Security score: **{security['score']}/100**",
        f"- Coverage: **{result['quality']['coverage_percent']}%**",
        (
            f"- Quality checks: lint=`{result['quality']['lint_status']}`, "
            f"tests=`{result['quality']['tests_status']}`"
        ),
        f"- Branch: `{run['branch']}`",
        f"- Commit: `{run['commit']}`",
        (
            "- Findings: "
            f"{security['counts']['critical']} critical, "
            f"{security['counts']['high']} high, "
            f"{security['counts']['medium']} medium, "
            f"{security['counts']['low']} low, "
            f"{security.get('unknown_count', 0)} unknown"
        ),
    ]

    unfixed_total = sum(security.get("unfixed_counts", {}).values())
    if unfixed_total > 0:
        lines.append(f"- Unfixed advisories reported separately: **{unfixed_total}**")

    if gate.get("reasons"):
        lines.extend(["", "## Release gate decisions", ""])
        for reason in gate["reasons"]:
            lines.append(f"- {reason}")

    lines.extend(["", "## Actionable findings", ""])
    for finding in security["findings"][:10]:
        lines.append(
            f"- **{finding['id']}** ({finding['severity'].upper()}) in "
            f"`{finding['package']} {finding['installed_version']}`: "
            f"{finding['action']}"
        )
    if not security["findings"]:
        lines.append("- No known vulnerabilities were reported.")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Normalize raw scanner evidence and evaluate the SentinelCI release gate."
    )
    parser.add_argument("--trivy", default="trivy-report.json")
    parser.add_argument("--pip-audit", default="pip-audit-report.json")
    parser.add_argument("--coverage", default="coverage.xml")
    parser.add_argument("--output", default="sentinelci-result.json")
    parser.add_argument("--summary", default="sentinelci-summary.md")
    parser.add_argument(
        "--sarif",
        default="",
        help="Optional output path for normalized SARIF 2.1.0 findings.",
    )
    parser.add_argument(
        "--table",
        default="",
        help="Optional output path for a plain-text findings table.",
    )
    parser.add_argument(
        "--allow-unknown",
        action="store_true",
        help="Do not block the release gate on unrated ('unknown') advisories.",
    )
    parser.add_argument(
        "--block-unfixed",
        action="store_true",
        help="Also block the release gate on unfixed critical/high advisories.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    result = build_result(args)
    Path(args.output).write_text(
        json.dumps(result, indent=2) + "\n",
        encoding="utf-8",
    )
    write_summary(result, Path(args.summary))

    if args.sarif:
        sarif_payload = build_sarif_report(result["security"]["findings"])
        Path(args.sarif).write_text(
            json.dumps(sarif_payload, indent=2) + "\n",
            encoding="utf-8",
        )

    if args.table:
        table_text = format_findings_table(result["security"]["findings"])
        Path(args.table).write_text(table_text, encoding="utf-8")

    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

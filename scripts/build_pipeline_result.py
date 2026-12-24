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

from sentinelci_core.gate import PolicyConfig, evaluate_gate  # noqa: E402
from sentinelci_core.normalizer import (  # noqa: E402
    build_sarif_report,
    deduplicate_findings,
    format_findings_table,
    load_gitleaks_report,
    load_pip_audit_report,
    load_sarif_report,
    load_trivy_report,
    parse_coverage,
)
from worker.scanners.sbom import (  # noqa: E402
    compute_file_sha256,
    generate_cyclonedx_sbom,
)


def _load_waivers(path_str: str) -> list[dict[str, Any]]:
    if not path_str:
        return []
    path = Path(path_str)
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    return data if isinstance(data, list) else []


def build_result(args: argparse.Namespace) -> dict[str, Any]:
    trivy_scan = load_trivy_report(Path(args.trivy))
    pip_audit_scan = load_pip_audit_report(Path(args.pip_audit))
    scanner_results = [trivy_scan, pip_audit_scan]

    sast_path = getattr(args, "sast", "")
    if sast_path:
        scanner_results.append(
            load_sarif_report(
                Path(sast_path), scanner_name="semgrep", default_category="sast"
            )
        )

    secrets_path = getattr(args, "secrets", "")
    if secrets_path:
        scanner_results.append(load_gitleaks_report(Path(secrets_path)))

    iac_path = getattr(args, "iac", "")
    if iac_path:
        scanner_results.append(
            load_trivy_report(Path(iac_path), scanner_name="trivy-iac")
        )

    raw_findings: list[dict[str, Any]] = []
    for scan in scanner_results:
        raw_findings.extend(scan.findings)

    findings = deduplicate_findings(raw_findings)
    coverage_percent, coverage_found = parse_coverage(Path(args.coverage))
    waivers = _load_waivers(getattr(args, "waivers", ""))

    policy = PolicyConfig(
        min_coverage_percent=float(getattr(args, "min_coverage", 0.0) or 0.0),
        block_on_unknown=not getattr(args, "allow_unknown", False),
        block_on_unfixed=getattr(args, "block_unfixed", False),
    )

    gate = evaluate_gate(
        findings=findings,
        scanner_results=scanner_results,
        tests_status=os.getenv("TEST_STATUS", "passed"),
        lint_status=os.getenv("LINT_STATUS", "passed"),
        coverage_percent=coverage_percent,
        policy=policy,
        waivers=waivers,
    )

    repository = os.getenv("GITHUB_REPOSITORY", "NR0498/sentinelci")
    run_id = os.getenv("GITHUB_RUN_ID", "local")
    server_url = os.getenv("GITHUB_SERVER_URL", "https://github.com")

    return {
        "schema_version": 2,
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
            "category_counts": gate["category_counts"],
            "unknown_count": gate["unknown_count"],
            "fixable_counts": gate["fixable_counts"],
            "unfixed_counts": gate["unfixed_counts"],
            "waived_count": gate["waived_count"],
            "waived_findings": gate["waived_findings"],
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
            "sbom_generated": bool(getattr(args, "sbom", "")),
            "discord_configured": bool(os.getenv("DISCORD_WEBHOOK_URL")),
        },
    }


def write_summary(result: dict[str, Any], path: Path) -> None:
    security = result["security"]
    run = result["run"]
    gate = security["gate"]
    cat_counts = security.get("category_counts", {})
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
        (
            "- Categories: "
            f"SAST={cat_counts.get('sast', 0)}, "
            f"SCA={cat_counts.get('sca', 0)}, "
            f"Container={cat_counts.get('container', 0)}, "
            f"Secrets={cat_counts.get('secrets', 0)}, "
            f"IaC={cat_counts.get('iac', 0)}"
        ),
    ]

    if security.get("waived_count", 0) > 0:
        lines.append(
            f"- Waived findings (time-bound): **{security['waived_count']}**"
        )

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
            f"- **{finding['id']}** [{finding.get('category', 'sca').upper()}/"
            f"{finding['severity'].upper()}] in "
            f"`{finding.get('file_path') or finding['package']}`: "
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
    parser.add_argument("--sast", default="", help="Optional SARIF SAST report path.")
    parser.add_argument("--secrets", default="", help="Optional Gitleaks JSON path.")
    parser.add_argument("--iac", default="", help="Optional Trivy config JSON path.")
    parser.add_argument("--waivers", default="", help="Optional waivers JSON file.")
    parser.add_argument("--coverage", default="coverage.xml")
    parser.add_argument("--min-coverage", type=float, default=0.0)
    parser.add_argument("--output", default="sentinelci-result.json")
    parser.add_argument("--summary", default="sentinelci-summary.md")
    parser.add_argument("--sarif", default="", help="Optional SARIF 2.1.0 output path.")
    parser.add_argument("--table", default="", help="Optional findings table path.")
    parser.add_argument("--sbom", default="", help="Optional CycloneDX 1.5 SBOM path.")
    parser.add_argument("--requirements", default="", help="Requirements file for SBOM.")
    parser.add_argument("--checksums", default="", help="Optional SHA256SUMS output path.")
    parser.add_argument("--allow-unknown", action="store_true")
    parser.add_argument("--block-unfixed", action="store_true")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    result = build_result(args)
    output_path = Path(args.output)
    summary_path = Path(args.summary)

    output_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    write_summary(result, summary_path)

    generated_files: list[Path] = [output_path, summary_path]

    if args.sarif:
        sarif_path = Path(args.sarif)
        sarif_payload = build_sarif_report(result["security"]["findings"])
        sarif_path.write_text(
            json.dumps(sarif_payload, indent=2) + "\n", encoding="utf-8"
        )
        generated_files.append(sarif_path)

    if args.table:
        table_path = Path(args.table)
        table_text = format_findings_table(result["security"]["findings"])
        table_path.write_text(table_text, encoding="utf-8")
        generated_files.append(table_path)

    if args.sbom:
        sbom_path = Path(args.sbom)
        sbom_payload = generate_cyclonedx_sbom(
            component_name=os.getenv("APP_IMAGE_NAME", "sentinelci-app"),
            component_version=os.getenv("IMAGE_TAG", "local"),
            requirements_path=Path(args.requirements) if args.requirements else None,
            trivy_report_path=Path(args.trivy) if Path(args.trivy).exists() else None,
        )
        sbom_path.write_text(
            json.dumps(sbom_payload, indent=2) + "\n", encoding="utf-8"
        )
        generated_files.append(sbom_path)

    if args.checksums:
        checksum_lines = [
            f"{compute_file_sha256(item)}  {item.name}"
            for item in generated_files
            if item.exists()
        ]
        Path(args.checksums).write_text(
            "\n".join(checksum_lines) + "\n", encoding="utf-8"
        )

    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

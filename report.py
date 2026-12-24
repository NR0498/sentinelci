import argparse
import json
from pathlib import Path
from typing import Any

from sentinelci_core.normalizer import deduplicate_findings, parse_trivy_payload
from sentinelci_core.scoring import (
    ALL_SEVERITIES,
    calculate_score,
    empty_counts,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Generate a SentinelCI security report.")
    parser.add_argument(
        "--input",
        default="trivy-report.json",
        help="Path to the Trivy JSON report.",
    )
    parser.add_argument(
        "--output",
        default="final-report.txt",
        help="Path to write the generated text report.",
    )
    parser.add_argument(
        "--label",
        default="PIPELINE REPORT",
        help="Optional label to display at the top of the report.",
    )
    parser.add_argument(
        "--fail-on-vulns",
        action="store_true",
        help="Exit with a non-zero code when high or critical findings exist.",
    )
    return parser.parse_args()


def load_report(report_path: Path) -> dict[str, Any]:
    if not report_path.exists():
        raise FileNotFoundError(f"{report_path} not found")
    payload = json.loads(report_path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or not isinstance(payload.get("Results"), list):
        raise ValueError(f"Invalid Trivy JSON structure in {report_path}")
    return payload


def summarize_vulnerabilities(
    payload: dict[str, Any],
) -> tuple[dict[str, int], list[dict[str, Any]]]:
    findings = deduplicate_findings(parse_trivy_payload(payload))
    counts = empty_counts(include_unknown=True)
    for finding in findings:
        severity = finding["severity"]
        if severity in ALL_SEVERITIES:
            counts[severity] += 1
        else:
            counts["unknown"] += 1
    return counts, findings


def build_reason(critical: int, high: int) -> str:
    if critical > 0:
        return "Critical vulnerabilities detected in the container image."
    if high > 0:
        return "High severity vulnerabilities detected in the container image."
    return "No high or critical vulnerabilities detected in the image scan."


def build_suggestions(critical: int, high: int) -> list[str]:
    suggestions = []

    if critical > 0:
        suggestions.append("- Immediately update or remove critical vulnerabilities.")
        suggestions.append("- Block deployment until critical issues are resolved.")
    if high > 0:
        suggestions.append("- Upgrade affected dependencies to a fixed version.")
        suggestions.append("- Rebuild the Docker image and rerun the Trivy scan.")
    if not suggestions:
        suggestions.append("- Security baseline passed. Continue with deployment checks.")
        suggestions.append("- Preserve the report artifact as evidence for the demo.")

    return suggestions


def format_findings(findings: list[dict[str, Any]], limit: int = 5) -> str:
    if not findings:
        return "None"

    lines = []
    for item in findings[:limit]:
        lines.append(
            "- [{severity}] {package} {installed_version} | fix: {fixed_version} | id: {id}".format(
                severity=item["severity"].upper(),
                package=item["package"],
                installed_version=item["installed_version"],
                fixed_version=item["fixed_version"],
                id=item["id"],
            )
        )
    return "\n".join(lines)


def generate_report(payload: dict[str, Any], label: str) -> tuple[str, bool]:
    counts, findings = summarize_vulnerabilities(payload)
    critical = counts.get("critical", 0)
    high = counts.get("high", 0)
    medium = counts.get("medium", 0)
    low = counts.get("low", 0)

    score = calculate_score(counts)
    passed = critical == 0 and high == 0
    status = "PASS" if passed else "FAIL"
    reason = build_reason(critical, high)
    suggestions_text = "\n".join(build_suggestions(critical, high))
    findings_text = format_findings(findings)

    report = f"""
============================================================
                SENTINELCI SECURITY REPORT
============================================================
REPORT LABEL    : {label}
STATUS          : {status}
SECURITY SCORE  : {score}/100

VULNERABILITY SUMMARY
- Critical: {critical}
- High    : {high}
- Medium  : {medium}
- Low     : {low}

REASON
{reason}

TOP FINDINGS
{findings_text}

RECOMMENDATIONS
{suggestions_text}
============================================================
""".strip()

    return report, passed


def main() -> int:
    args = parse_args()

    try:
        payload = load_report(Path(args.input))
        report, passed = generate_report(payload, args.label)
    except FileNotFoundError as exc:
        print(exc)
        return 1
    except (json.JSONDecodeError, ValueError) as exc:
        print(f"Invalid Trivy report in {args.input}: {exc}")
        return 1

    Path(args.output).write_text(f"{report}\n", encoding="utf-8")
    print(report)

    if args.fail_on_vulns and not passed:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

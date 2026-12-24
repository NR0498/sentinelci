from typing import Any

from sentinelci_core.normalizer import ScannerLoadResult
from sentinelci_core.scoring import (
    ALL_SEVERITIES,
    SEVERITIES,
    calculate_score,
    empty_counts,
)


def normalize_stage_status(raw: str | None) -> str:
    value = (raw or "").strip().lower()
    if value in {"passed", "pass", "success", "succeeded"}:
        return "passed"
    if value in {"failed", "fail", "failure", "error"}:
        return "failed"
    if value in {"cancelled", "canceled"}:
        return "cancelled"
    if value == "skipped":
        return "skipped"
    return "unknown"


def evaluate_gate(
    findings: list[dict[str, Any]],
    scanner_results: list[ScannerLoadResult],
    tests_status: str = "passed",
    lint_status: str = "passed",
    block_on_unknown: bool = True,
    block_on_unfixed: bool = False,
) -> dict[str, Any]:
    counts = empty_counts(include_unknown=False)
    all_counts = empty_counts(include_unknown=True)
    fixable_counts = empty_counts(include_unknown=True)
    unfixed_counts = empty_counts(include_unknown=True)

    for finding in findings:
        severity = str(finding.get("severity", "unknown")).lower()
        if severity not in ALL_SEVERITIES:
            severity = "unknown"
        all_counts[severity] += 1
        if severity in SEVERITIES:
            counts[severity] += 1
        if finding.get("fix_available", True):
            fixable_counts[severity] += 1
        else:
            unfixed_counts[severity] += 1

    normalized_tests = normalize_stage_status(tests_status)
    normalized_lint = normalize_stage_status(lint_status)

    scanner_statuses: dict[str, dict[str, Any]] = {}
    reasons: list[str] = []
    evidence_complete = True

    for scan in scanner_results:
        scanner_statuses[scan.scanner] = {
            "status": scan.status,
            "ok": scan.ok,
            "error": scan.error,
        }
        if not scan.ok:
            evidence_complete = False
            reasons.append(
                scan.error
                or f"Required scanner '{scan.scanner}' did not succeed ({scan.status})."
            )

    if not scanner_results:
        evidence_complete = False
        reasons.append("No scanner evidence was provided to the release gate.")

    if normalized_lint != "passed":
        reasons.append(f"Lint stage did not pass (status: {normalized_lint}).")

    if normalized_tests != "passed":
        reasons.append(f"Test stage did not pass (status: {normalized_tests}).")

    blocking_counts = all_counts if block_on_unfixed else fixable_counts

    if blocking_counts["critical"] > 0:
        reasons.append(
            f"Detected {blocking_counts['critical']} blocking critical "
            "vulnerability finding(s)."
        )
    if blocking_counts["high"] > 0:
        reasons.append(
            f"Detected {blocking_counts['high']} blocking high "
            "vulnerability finding(s)."
        )
    if block_on_unknown and blocking_counts["unknown"] > 0:
        reasons.append(
            f"Detected {blocking_counts['unknown']} unrated ('unknown') "
            "vulnerability finding(s) requiring severity review."
        )

    gate_passed = len(reasons) == 0
    security_failed = (
        not evidence_complete
        or blocking_counts["critical"] > 0
        or blocking_counts["high"] > 0
        or (block_on_unknown and blocking_counts["unknown"] > 0)
    )
    security_status = "failed" if security_failed else "passed"
    run_status = "passed" if gate_passed else "failed"
    score = 0 if not evidence_complete else calculate_score(blocking_counts)

    return {
        "passed": gate_passed,
        "run_status": run_status,
        "security_status": security_status,
        "score": score,
        "counts": counts,
        "unknown_count": all_counts["unknown"],
        "fixable_counts": fixable_counts,
        "unfixed_counts": unfixed_counts,
        "evidence_complete": evidence_complete,
        "scanner_statuses": scanner_statuses,
        "tests_status": normalized_tests,
        "lint_status": normalized_lint,
        "policy": (
            "Fail closed on missing/invalid scanner evidence, failed lint or tests, "
            "or any blocking critical/high/unrated vulnerability."
        ),
        "reasons": reasons,
    }

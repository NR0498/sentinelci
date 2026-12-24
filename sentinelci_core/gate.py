from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from sentinelci_core.normalizer import ScannerLoadResult
from sentinelci_core.scoring import (
    ALL_SEVERITIES,
    SEVERITIES,
    calculate_score,
    empty_counts,
)


@dataclass
class PolicyConfig:
    max_critical: int = 0
    max_high: int = 0
    max_medium: int | None = None
    max_low: int | None = None
    max_secrets: int = 0
    min_coverage_percent: float = 0.0
    block_on_unknown: bool = True
    block_on_unfixed: bool = False
    allow_secret_waivers: bool = False
    mandatory_scanners: list[str] = field(default_factory=list)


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


def _parse_iso_dt(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, str) and value.strip():
        cleaned = value.strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return None


def _build_active_waiver_map(
    waivers: list[dict[str, Any]] | None,
    now: datetime,
) -> dict[str, dict[str, Any]]:
    active: dict[str, dict[str, Any]] = {}
    for waiver in waivers or []:
        fp = str(waiver.get("fingerprint") or "").strip()
        if not fp:
            continue
        if waiver.get("revoked_at"):
            continue
        expires_at = _parse_iso_dt(waiver.get("expires_at"))
        if expires_at is None or expires_at <= now:
            continue
        active[fp] = {
            "fingerprint": fp,
            "reason": str(waiver.get("reason") or ""),
            "approved_by": str(waiver.get("approved_by") or ""),
            "expires_at": expires_at.isoformat(),
        }
    return active


def evaluate_gate(
    findings: list[dict[str, Any]],
    scanner_results: list[ScannerLoadResult],
    tests_status: str = "passed",
    lint_status: str = "passed",
    coverage_percent: float | None = None,
    block_on_unknown: bool = True,
    block_on_unfixed: bool = False,
    policy: PolicyConfig | None = None,
    waivers: list[dict[str, Any]] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    effective_policy = policy or PolicyConfig(
        block_on_unknown=block_on_unknown,
        block_on_unfixed=block_on_unfixed,
    )
    eval_now = now or datetime.now(timezone.utc)
    active_waivers = _build_active_waiver_map(waivers, eval_now)

    counts = empty_counts(include_unknown=False)
    all_counts = empty_counts(include_unknown=True)
    fixable_counts = empty_counts(include_unknown=True)
    unfixed_counts = empty_counts(include_unknown=True)
    category_counts: dict[str, int] = {
        "sast": 0,
        "sca": 0,
        "container": 0,
        "secrets": 0,
        "iac": 0,
        "unknown": 0,
    }
    waived_findings: list[dict[str, Any]] = []
    open_secrets_count = 0

    for finding in findings:
        severity = str(finding.get("severity", "unknown")).lower()
        if severity not in ALL_SEVERITIES:
            severity = "unknown"
        category = str(finding.get("category", "sca")).lower()
        if category not in category_counts:
            category = "unknown"

        fp = str(finding.get("fingerprint") or "")
        waiver = active_waivers.get(fp)
        waiver_allowed = waiver is not None and (
            category != "secrets" or effective_policy.allow_secret_waivers
        )
        if waiver_allowed:
            waived_copy = dict(finding)
            waived_copy["waived"] = True
            waived_copy["waiver"] = waiver
            waived_findings.append(waived_copy)
            continue

        all_counts[severity] += 1
        category_counts[category] += 1
        if category == "secrets":
            open_secrets_count += 1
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

    for mandatory in effective_policy.mandatory_scanners:
        m_key = mandatory.strip().lower()
        if m_key not in {k.lower() for k in scanner_statuses}:
            evidence_complete = False
            reasons.append(
                f"Mandatory scanner '{mandatory}' evidence is missing."
            )

    if normalized_lint != "passed":
        reasons.append(f"Lint stage did not pass (status: {normalized_lint}).")

    if normalized_tests != "passed":
        reasons.append(f"Test stage did not pass (status: {normalized_tests}).")

    if (
        coverage_percent is not None
        and effective_policy.min_coverage_percent > 0.0
        and coverage_percent < effective_policy.min_coverage_percent
    ):
        reasons.append(
            f"Coverage {coverage_percent:.1f}% is below policy minimum "
            f"{effective_policy.min_coverage_percent:.1f}%."
        )

    blocking_counts = (
        all_counts if effective_policy.block_on_unfixed else fixable_counts
    )

    if open_secrets_count > effective_policy.max_secrets:
        reasons.append(
            f"Detected {open_secrets_count} exposed secret finding(s) "
            f"(policy limit: {effective_policy.max_secrets})."
        )
    if blocking_counts["critical"] > effective_policy.max_critical:
        reasons.append(
            f"Detected {blocking_counts['critical']} blocking critical "
            f"vulnerability finding(s) (policy limit: {effective_policy.max_critical})."
        )
    if blocking_counts["high"] > effective_policy.max_high:
        reasons.append(
            f"Detected {blocking_counts['high']} blocking high "
            f"vulnerability finding(s) (policy limit: {effective_policy.max_high})."
        )
    if (
        effective_policy.max_medium is not None
        and blocking_counts["medium"] > effective_policy.max_medium
    ):
        reasons.append(
            f"Detected {blocking_counts['medium']} blocking medium "
            f"finding(s) (policy limit: {effective_policy.max_medium})."
        )
    if (
        effective_policy.max_low is not None
        and blocking_counts["low"] > effective_policy.max_low
    ):
        reasons.append(
            f"Detected {blocking_counts['low']} blocking low "
            f"finding(s) (policy limit: {effective_policy.max_low})."
        )
    if effective_policy.block_on_unknown and blocking_counts["unknown"] > 0:
        reasons.append(
            f"Detected {blocking_counts['unknown']} unrated ('unknown') "
            "vulnerability finding(s) requiring severity review."
        )

    gate_passed = len(reasons) == 0
    security_failed = (
        not evidence_complete
        or open_secrets_count > effective_policy.max_secrets
        or blocking_counts["critical"] > effective_policy.max_critical
        or blocking_counts["high"] > effective_policy.max_high
        or (
            effective_policy.max_medium is not None
            and blocking_counts["medium"] > effective_policy.max_medium
        )
        or (
            effective_policy.max_low is not None
            and blocking_counts["low"] > effective_policy.max_low
        )
        or (effective_policy.block_on_unknown and blocking_counts["unknown"] > 0)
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
        "category_counts": category_counts,
        "unknown_count": all_counts["unknown"],
        "fixable_counts": fixable_counts,
        "unfixed_counts": unfixed_counts,
        "waived_count": len(waived_findings),
        "waived_findings": waived_findings,
        "evidence_complete": evidence_complete,
        "scanner_statuses": scanner_statuses,
        "tests_status": normalized_tests,
        "lint_status": normalized_lint,
        "policy": (
            "Fail closed on missing/invalid scanner evidence, failed lint or tests, "
            "exposed secrets, coverage floor violations, or findings exceeding "
            "configured severity limits."
        ),
        "reasons": reasons,
    }

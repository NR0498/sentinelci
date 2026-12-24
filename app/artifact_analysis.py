import json
import re
from typing import Any

from sentinelci_core.normalizer import deduplicate_findings, parse_trivy_payload
from sentinelci_core.scoring import (
    SEVERITIES,
    calculate_score,
    empty_counts,
)


_SEVERITY_LINE_RE = re.compile(
    r"^(?:[-*•]\s*)?"
    r"(?P<severity>critical|high|medium|low)"
    r"(?:\s+vulnerabilit(?:y|ies))?"
    r"\s*[:=]\s*"
    r"(?P<value>\S+)\s*$",
    re.IGNORECASE,
)


def _review_result(analyzer: str) -> dict[str, Any]:
    return {
        "status": "REVIEW",
        "score": None,
        "vulnerabilities": empty_counts(),
        "analyzer": analyzer,
    }


def _result(
    counts: dict[str, int],
    analyzer: str = "unknown",
) -> dict[str, Any]:
    computed_status = (
        "FAIL"
        if counts["critical"] > 0 or counts["high"] > 0
        else "PASS"
    )
    return {
        "status": computed_status,
        "score": calculate_score(counts),
        "vulnerabilities": counts,
        "analyzer": analyzer,
    }


def _parse_non_negative_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _analyze_json(payload: Any) -> dict[str, Any] | None:
    if not isinstance(payload, dict):
        return None

    summary = payload.get("vulnerabilities")
    if isinstance(summary, dict):
        counts = empty_counts()
        matched_any = False
        for severity in SEVERITIES:
            if severity in summary:
                parsed = _parse_non_negative_int(summary[severity])
                if parsed is None:
                    return None
                counts[severity] = parsed
                matched_any = True
        if not matched_any:
            return None
        return _result(counts, analyzer="sentinelci-json")

    security = payload.get("security")
    if isinstance(security, dict) and isinstance(security.get("counts"), dict):
        counts = empty_counts()
        matched_any = False
        for severity in SEVERITIES:
            if severity in security["counts"]:
                parsed = _parse_non_negative_int(security["counts"][severity])
                if parsed is None:
                    return None
                counts[severity] = parsed
                matched_any = True
        if matched_any:
            return _result(counts, analyzer="sentinelci-result-json")

    if "Results" in payload:
        try:
            findings = deduplicate_findings(parse_trivy_payload(payload))
        except ValueError:
            return None
        counts = empty_counts()
        for finding in findings:
            severity = finding["severity"]
            if severity in counts:
                counts[severity] += 1
        return _result(counts, analyzer="trivy-json")

    return None


def _analyze_text(text: str) -> dict[str, Any] | None:
    counts = empty_counts()
    matched_severities: set[str] = set()

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = _SEVERITY_LINE_RE.match(line)
        if not match:
            continue
        severity = match.group("severity").lower()
        raw_value = match.group("value")
        parsed = _parse_non_negative_int(raw_value)
        if parsed is None:
            # Explicit severity line with negative/malformed count must fail closed to REVIEW.
            return None
        if severity not in matched_severities:
            counts[severity] = parsed
            matched_severities.add(severity)

    if not matched_severities:
        return None
    return _result(counts, analyzer="text-report")


def analyze_artifact(
    content: bytes,
    filename: str,
    content_type: str,
) -> dict[str, Any]:
    if not content:
        return _review_result("empty-file")

    # Reject binary data containing null bytes even if disguised with a .txt/.json extension.
    if b"\x00" in content:
        return _review_result("unsupported-file")

    normalized_type = (content_type or "").lower()
    lower_name = (filename or "").lower()
    is_text = (
        normalized_type.startswith("text/")
        or "json" in normalized_type
        or lower_name.endswith((".txt", ".log", ".json"))
    )
    if not is_text:
        return _review_result("unsupported-file")

    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        return _review_result("unsupported-file")

    if lower_name.endswith(".json") or "json" in normalized_type:
        try:
            json_result = _analyze_json(json.loads(text))
        except json.JSONDecodeError:
            json_result = None
        if json_result:
            return json_result

    text_result = _analyze_text(text)
    if text_result:
        return text_result
    return _review_result("unrecognized-report")

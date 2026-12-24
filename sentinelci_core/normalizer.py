import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    from defusedxml import ElementTree as SafeElementTree
except ImportError:  # pragma: no cover - defusedxml is installed in standard env
    from xml.etree import ElementTree as SafeElementTree

from sentinelci_core.scoring import SEVERITY_ORDER


@dataclass
class ScannerLoadResult:
    scanner: str
    status: str  # "ok" | "missing" | "invalid_json" | "invalid_schema"
    findings: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.status == "ok"


def _cvss_to_severity(score: float | None) -> str:
    if score is None:
        return "unknown"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "unknown"


def _extract_trivy_cvss(item: dict[str, Any]) -> float | None:
    cvss = item.get("CVSS")
    if not isinstance(cvss, dict):
        return None
    scores: list[float] = []
    for source_data in cvss.values():
        if not isinstance(source_data, dict):
            continue
        for key in ("V3Score", "V4Score", "V2Score"):
            value = source_data.get(key)
            if isinstance(value, (int, float)):
                scores.append(float(value))
    return max(scores) if scores else None


def _extract_pip_audit_severity(vulnerability: dict[str, Any]) -> tuple[str, float | None]:
    explicit = vulnerability.get("severity")
    if isinstance(explicit, str) and explicit.strip():
        normalized = explicit.strip().lower()
        if normalized in SEVERITY_ORDER:
            return normalized, None

    db_specific = vulnerability.get("database_specific")
    if isinstance(db_specific, dict):
        db_sev = db_specific.get("severity")
        if isinstance(db_sev, str) and db_sev.strip().lower() in SEVERITY_ORDER:
            return db_sev.strip().lower(), None

    cvss_val = vulnerability.get("cvss_score")
    if isinstance(cvss_val, (int, float)):
        return _cvss_to_severity(float(cvss_val)), float(cvss_val)

    return "unknown", None


def canonicalize_vulnerability_id(
    vuln_id: str,
    aliases: list[str] | None = None,
) -> tuple[str, list[str]]:
    raw_ids: list[str] = []
    for candidate in [vuln_id, *(aliases or [])]:
        if isinstance(candidate, str) and candidate.strip():
            upper = candidate.strip().upper()
            if upper not in raw_ids:
                raw_ids.append(upper)

    if not raw_ids:
        return "UNKNOWN", []

    cves = sorted(item for item in raw_ids if item.startswith("CVE-"))
    if cves:
        canonical = cves[0]
    else:
        ghsas = sorted(item for item in raw_ids if item.startswith("GHSA-"))
        canonical = ghsas[0] if ghsas else raw_ids[0]

    other_aliases = sorted(item for item in raw_ids if item != canonical)
    return canonical, other_aliases


def normalize_finding(
    source: str,
    vulnerability_id: str,
    package: str,
    installed: str,
    fixed: str,
    severity: str,
    title: str,
    url: str = "",
    aliases: list[str] | None = None,
    target: str = "",
    cvss_score: float | None = None,
) -> dict[str, Any]:
    severity_name = (severity or "unknown").strip().lower()
    if severity_name not in SEVERITY_ORDER:
        severity_name = "unknown"
    canonical_id, other_aliases = canonicalize_vulnerability_id(
        vulnerability_id,
        aliases,
    )
    fixed_clean = (fixed or "").strip()
    fix_available = bool(fixed_clean)
    finding: dict[str, Any] = {
        "source": source,
        "id": canonical_id,
        "original_id": (vulnerability_id or "Unknown").strip(),
        "package": (package or "Unknown").strip(),
        "installed_version": (installed or "Unknown").strip(),
        "fixed_version": fixed_clean or "Not available",
        "fix_available": fix_available,
        "severity": severity_name,
        "title": (title or "No advisory summary provided").strip(),
        "url": (url or "").strip(),
        "action": (
            f"Upgrade {package} to {fixed_clean} or later."
            if fix_available
            else f"Review or replace {package}; no fixed version was reported."
        ),
    }
    if other_aliases:
        finding["aliases"] = ", ".join(other_aliases)
    if target:
        finding["target"] = target
    if cvss_score is not None:
        finding["cvss_score"] = round(float(cvss_score), 1)
    return finding


def parse_trivy_payload(payload: Any) -> list[dict[str, Any]]:
    if not isinstance(payload, dict) or not isinstance(payload.get("Results"), list):
        raise ValueError("Trivy report must be a JSON object containing a 'Results' list.")

    findings: list[dict[str, Any]] = []
    for result in payload["Results"]:
        if not isinstance(result, dict):
            raise ValueError("Each entry in Trivy 'Results' must be an object.")
        vulns = result.get("Vulnerabilities")
        if vulns is None:
            continue
        if not isinstance(vulns, list):
            raise ValueError("Trivy 'Vulnerabilities' field must be a list or null.")
        target = str(result.get("Target", "unknown-target"))
        for item in vulns:
            if not isinstance(item, dict):
                continue
            cvss_score = _extract_trivy_cvss(item)
            raw_severity = str(item.get("Severity", "")).strip()
            if not raw_severity and cvss_score is not None:
                raw_severity = _cvss_to_severity(cvss_score)
            findings.append(
                normalize_finding(
                    source="Trivy",
                    vulnerability_id=str(item.get("VulnerabilityID", "Unknown")),
                    package=str(item.get("PkgName", "Unknown")),
                    installed=str(item.get("InstalledVersion", "Unknown")),
                    fixed=str(item.get("FixedVersion") or ""),
                    severity=raw_severity or "unknown",
                    title=str(item.get("Title") or item.get("Description") or ""),
                    url=str(item.get("PrimaryURL") or ""),
                    target=target,
                    cvss_score=cvss_score,
                )
            )
    return findings


def load_trivy_report(path: Path) -> ScannerLoadResult:
    if not path.exists():
        return ScannerLoadResult(
            scanner="trivy",
            status="missing",
            error=f"Trivy report not found: {path}",
        )
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return ScannerLoadResult(
            scanner="trivy",
            status="invalid_json",
            error=f"Failed to parse Trivy JSON ({path}): {exc}",
        )
    try:
        findings = parse_trivy_payload(payload)
    except ValueError as exc:
        return ScannerLoadResult(
            scanner="trivy",
            status="invalid_schema",
            error=str(exc),
        )
    return ScannerLoadResult(scanner="trivy", status="ok", findings=findings)


def parse_pip_audit_payload(payload: Any) -> list[dict[str, Any]]:
    if not isinstance(payload, dict) or not isinstance(payload.get("dependencies"), list):
        raise ValueError(
            "pip-audit report must be a JSON object containing a 'dependencies' list."
        )

    findings: list[dict[str, Any]] = []
    for dependency in payload["dependencies"]:
        if not isinstance(dependency, dict):
            raise ValueError("Each pip-audit dependency entry must be an object.")
        vulns = dependency.get("vulns") or []
        if not isinstance(vulns, list):
            raise ValueError("pip-audit 'vulns' field must be a list.")
        for vulnerability in vulns:
            if not isinstance(vulnerability, dict):
                continue
            fixes = vulnerability.get("fix_versions") or []
            aliases = vulnerability.get("aliases") or []
            vuln_id = str(vulnerability.get("id", "Unknown"))
            severity, cvss_score = _extract_pip_audit_severity(vulnerability)
            findings.append(
                normalize_finding(
                    source="pip-audit",
                    vulnerability_id=vuln_id,
                    package=str(dependency.get("name", "Unknown")),
                    installed=str(dependency.get("version", "Unknown")),
                    fixed=str(fixes[0]) if fixes else "",
                    severity=severity,
                    title=str(vulnerability.get("description") or ""),
                    url=(
                        f"https://osv.dev/vulnerability/{vuln_id}"
                        if vuln_id and vuln_id != "Unknown"
                        else ""
                    ),
                    aliases=[str(a) for a in aliases if a],
                    cvss_score=cvss_score,
                )
            )
    return findings


def load_pip_audit_report(path: Path) -> ScannerLoadResult:
    if not path.exists():
        return ScannerLoadResult(
            scanner="pip-audit",
            status="missing",
            error=f"pip-audit report not found: {path}",
        )
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return ScannerLoadResult(
            scanner="pip-audit",
            status="invalid_json",
            error=f"Failed to parse pip-audit JSON ({path}): {exc}",
        )
    try:
        findings = parse_pip_audit_payload(payload)
    except ValueError as exc:
        return ScannerLoadResult(
            scanner="pip-audit",
            status="invalid_schema",
            error=str(exc),
        )
    return ScannerLoadResult(scanner="pip-audit", status="ok", findings=findings)


def _merge_finding(existing: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    merged = dict(existing)

    # Combine sources deterministically.
    sources = [s.strip() for s in existing["source"].split(",") if s.strip()]
    for src in [s.strip() for s in incoming["source"].split(",") if s.strip()]:
        if src not in sources:
            sources.append(src)
    merged["source"] = ", ".join(sources)

    # Pick higher-priority (more severe, non-unknown) severity.
    if SEVERITY_ORDER[incoming["severity"]] < SEVERITY_ORDER[existing["severity"]]:
        merged["severity"] = incoming["severity"]

    # Merge aliases including original IDs that differ from canonical ID.
    alias_set: set[str] = set()
    for item in (existing, incoming):
        if item.get("aliases"):
            alias_set.update(a.strip() for a in str(item["aliases"]).split(",") if a.strip())
        orig = str(item.get("original_id", "")).strip().upper()
        if orig and orig != merged["id"]:
            alias_set.add(orig)
    alias_set.discard(merged["id"])
    if alias_set:
        merged["aliases"] = ", ".join(sorted(alias_set))

    # Prefer populated fix / URL / title / CVSS metadata.
    if not existing.get("fix_available") and incoming.get("fix_available"):
        merged["fixed_version"] = incoming["fixed_version"]
        merged["fix_available"] = True
        merged["action"] = incoming["action"]
    if not existing.get("url") and incoming.get("url"):
        merged["url"] = incoming["url"]
    if (
        existing.get("title") == "No advisory summary provided"
        and incoming.get("title") != "No advisory summary provided"
    ):
        merged["title"] = incoming["title"]
    if incoming.get("cvss_score") is not None:
        if existing.get("cvss_score") is None or incoming["cvss_score"] > existing["cvss_score"]:
            merged["cvss_score"] = incoming["cvss_score"]
    if not existing.get("target") and incoming.get("target"):
        merged["target"] = incoming["target"]

    return merged


def deduplicate_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    unique: dict[tuple[str, str], dict[str, Any]] = {}
    for finding in findings:
        key = (finding["id"].upper(), finding["package"].lower())
        existing = unique.get(key)
        if existing is None:
            unique[key] = dict(finding)
        else:
            unique[key] = _merge_finding(existing, finding)
    return sorted(
        unique.values(),
        key=lambda item: (
            SEVERITY_ORDER[item["severity"]],
            item["package"].lower(),
            item["id"],
        ),
    )


def parse_coverage(path: Path) -> tuple[float, bool]:
    if not path.exists():
        return 0.0, False
    try:
        root = SafeElementTree.parse(path).getroot()
        line_rate = float(root.attrib.get("line-rate", 0))
    except (OSError, ValueError, SafeElementTree.ParseError):
        return 0.0, False
    return round(max(min(line_rate * 100, 100.0), 0.0), 1), True


def format_findings_table(findings: list[dict[str, Any]]) -> str:
    if not findings:
        return "No vulnerabilities detected.\n"

    headers = ("SEVERITY", "ID", "PACKAGE", "INSTALLED", "FIXED", "SOURCE")
    rows = [
        (
            item["severity"].upper(),
            item["id"],
            item["package"],
            item["installed_version"],
            item["fixed_version"],
            item["source"],
        )
        for item in findings
    ]
    widths = [
        max(len(headers[idx]), *(len(row[idx]) for row in rows))
        for idx in range(len(headers))
    ]
    fmt = " | ".join(f"{{:<{width}}}" for width in widths)
    sep = "-+-".join("-" * width for width in widths)
    lines = [fmt.format(*headers), sep]
    lines.extend(fmt.format(*row) for row in rows)
    return "\n".join(lines) + "\n"


def _sarif_level(severity: str) -> str:
    if severity in {"critical", "high"}:
        return "error"
    if severity == "medium":
        return "warning"
    return "note"


def build_sarif_report(
    findings: list[dict[str, Any]],
    tool_name: str = "SentinelCI",
) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for item in findings:
        rule_id = item["id"]
        if rule_id not in rules:
            rule: dict[str, Any] = {
                "id": rule_id,
                "shortDescription": {"text": item["title"][:200]},
                "properties": {
                    "tags": ["security", item["severity"]],
                    "security-severity": (
                        str(item["cvss_score"])
                        if item.get("cvss_score") is not None
                        else (
                            "9.5"
                            if item["severity"] == "critical"
                            else "7.5"
                            if item["severity"] == "high"
                            else "5.0"
                            if item["severity"] == "medium"
                            else "2.5"
                        )
                    ),
                },
            }
            if item.get("url"):
                rule["helpUri"] = item["url"]
            rules[rule_id] = rule

        artifact_uri = item.get("target") or "app/requirements.txt"
        results.append(
            {
                "ruleId": rule_id,
                "level": _sarif_level(item["severity"]),
                "message": {
                    "text": (
                        f"{item['id']} ({item['severity'].upper()}) in "
                        f"{item['package']} {item['installed_version']}. "
                        f"{item['action']}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": 1},
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "informationUri": "https://github.com/NR0498/sentinelci",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }

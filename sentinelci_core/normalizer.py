import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    from defusedxml import ElementTree as SafeElementTree
except ImportError:  # pragma: no cover - defusedxml is installed in standard env
    from xml.etree import ElementTree as SafeElementTree

from sentinelci_core.scoring import SEVERITY_ORDER

VALID_CATEGORIES = frozenset({"sast", "sca", "container", "secrets", "iac", "unknown"})


@dataclass
class ScannerLoadResult:
    scanner: str
    status: str  # "ok" | "missing" | "invalid_json" | "invalid_schema" | "error"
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


def _extract_pip_audit_severity(
    vulnerability: dict[str, Any],
) -> tuple[str, float | None]:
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


def compute_fingerprint(
    category: str,
    advisory_id: str,
    package: str = "",
    file_path: str = "",
    line_number: int | None = None,
) -> str:
    raw = "|".join(
        [
            category.strip().lower(),
            advisory_id.strip().upper(),
            package.strip().lower(),
            file_path.strip(),
            str(line_number or ""),
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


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
    category: str = "sca",
    file_path: str = "",
    line_number: int | None = None,
    cwe: str = "",
    action_override: str = "",
    fix_available_override: bool | None = None,
) -> dict[str, Any]:
    severity_name = (severity or "unknown").strip().lower()
    if severity_name not in SEVERITY_ORDER:
        severity_name = "unknown"
    category_name = (category or "unknown").strip().lower()
    if category_name not in VALID_CATEGORIES:
        category_name = "unknown"

    canonical_id, other_aliases = canonicalize_vulnerability_id(
        vulnerability_id,
        aliases,
    )
    fixed_clean = (fixed or "").strip()
    fix_available = (
        fix_available_override
        if fix_available_override is not None
        else bool(fixed_clean)
    )
    pkg_clean = (package or "Unknown").strip()
    file_clean = (file_path or target or "").strip()

    if action_override:
        action_text = action_override.strip()
    elif fix_available and fixed_clean:
        action_text = f"Upgrade {pkg_clean} to {fixed_clean} or later."
    elif category_name == "secrets":
        action_text = (
            "Revoke and rotate the exposed credential immediately and scrub it "
            "from Git history."
        )
    elif category_name in {"sast", "iac"}:
        action_text = f"Remediate {canonical_id} in {file_clean or 'affected file'}."
    else:
        action_text = (
            f"Review or replace {pkg_clean}; no fixed version was reported."
        )

    finding: dict[str, Any] = {
        "source": source,
        "category": category_name,
        "id": canonical_id,
        "original_id": (vulnerability_id or "Unknown").strip(),
        "fingerprint": compute_fingerprint(
            category=category_name,
            advisory_id=canonical_id,
            package="" if category_name in {"sast", "iac", "secrets"} else pkg_clean,
            file_path=file_clean if category_name in {"sast", "iac", "secrets"} else "",
            line_number=line_number,
        ),
        "package": pkg_clean,
        "installed_version": (installed or "Unknown").strip(),
        "fixed_version": fixed_clean or "Not available",
        "fix_available": fix_available,
        "severity": severity_name,
        "title": (title or "No advisory summary provided").strip(),
        "url": (url or "").strip(),
        "action": action_text,
    }
    if other_aliases:
        finding["aliases"] = ", ".join(other_aliases)
    if target:
        finding["target"] = target
    if file_clean:
        finding["file_path"] = file_clean
    if line_number is not None:
        finding["line_number"] = int(line_number)
    if cwe:
        finding["cwe"] = cwe.strip().upper()
    if cvss_score is not None:
        finding["cvss_score"] = round(float(cvss_score), 1)
    return finding


def parse_trivy_payload(payload: Any) -> list[dict[str, Any]]:
    if not isinstance(payload, dict) or not isinstance(payload.get("Results"), list):
        raise ValueError(
            "Trivy report must be a JSON object containing a 'Results' list."
        )

    findings: list[dict[str, Any]] = []
    for result in payload["Results"]:
        if not isinstance(result, dict):
            raise ValueError("Each entry in Trivy 'Results' must be an object.")
        target = str(result.get("Target", "unknown-target"))
        result_class = str(result.get("Class", "")).lower()

        # 1. Container OS & language library vulnerabilities.
        vulns = result.get("Vulnerabilities")
        if vulns is not None:
            if not isinstance(vulns, list):
                raise ValueError(
                    "Trivy 'Vulnerabilities' field must be a list or null."
                )
            vuln_category = "container" if result_class == "os-pkgs" else "sca"
            for item in vulns:
                if not isinstance(item, dict):
                    continue
                cvss_score = _extract_trivy_cvss(item)
                raw_severity = str(item.get("Severity", "")).strip()
                if not raw_severity and cvss_score is not None:
                    raw_severity = _cvss_to_severity(cvss_score)
                cwe_ids = item.get("CweIDs") or []
                findings.append(
                    normalize_finding(
                        source="Trivy",
                        category=vuln_category,
                        vulnerability_id=str(item.get("VulnerabilityID", "Unknown")),
                        package=str(item.get("PkgName", "Unknown")),
                        installed=str(item.get("InstalledVersion", "Unknown")),
                        fixed=str(item.get("FixedVersion") or ""),
                        severity=raw_severity or "unknown",
                        title=str(
                            item.get("Title") or item.get("Description") or ""
                        ),
                        url=str(item.get("PrimaryURL") or ""),
                        target=target,
                        cvss_score=cvss_score,
                        cwe=str(cwe_ids[0]) if cwe_ids else "",
                    )
                )

        # 2. IaC Misconfigurations (Dockerfile, Terraform, Kubernetes, Compose).
        misconfigs = result.get("Misconfigurations")
        if misconfigs is not None:
            if not isinstance(misconfigs, list):
                raise ValueError(
                    "Trivy 'Misconfigurations' field must be a list or null."
                )
            for item in misconfigs:
                if not isinstance(item, dict):
                    continue
                if str(item.get("Status", "FAIL")).upper() == "PASS":
                    continue
                cause = item.get("CauseMetadata") or {}
                start_line = cause.get("StartLine")
                resolution = str(item.get("Resolution") or "")
                findings.append(
                    normalize_finding(
                        source="Trivy-IaC",
                        category="iac",
                        vulnerability_id=str(
                            item.get("ID") or item.get("AVDID") or "IAC-UNKNOWN"
                        ),
                        package=target,
                        installed="config",
                        fixed="Remediate IaC",
                        severity=str(item.get("Severity") or "medium"),
                        title=str(item.get("Title") or item.get("Message") or ""),
                        url=str(item.get("PrimaryURL") or ""),
                        target=target,
                        file_path=target,
                        line_number=(
                            int(start_line)
                            if isinstance(start_line, int) and start_line > 0
                            else None
                        ),
                        action_override=resolution,
                        fix_available_override=True,
                    )
                )

        # 3. Trivy built-in secret findings (never copy raw secret value!).
        secrets = result.get("Secrets")
        if secrets is not None:
            if not isinstance(secrets, list):
                raise ValueError("Trivy 'Secrets' field must be a list or null.")
            for item in secrets:
                if not isinstance(item, dict):
                    continue
                start_line = item.get("StartLine")
                findings.append(
                    normalize_finding(
                        source="Trivy-Secrets",
                        category="secrets",
                        vulnerability_id=str(item.get("RuleID") or "SECRET-LEAK"),
                        package=target,
                        installed="source",
                        fixed="Rotate & Remove",
                        severity=str(item.get("Severity") or "critical"),
                        title=str(
                            item.get("Title")
                            or f"Potential secret exposed ({item.get('Category', 'secret')})"
                        ),
                        target=target,
                        file_path=target,
                        line_number=(
                            int(start_line)
                            if isinstance(start_line, int) and start_line > 0
                            else None
                        ),
                        fix_available_override=True,
                    )
                )
    return findings


def load_trivy_report(path: Path, scanner_name: str = "trivy") -> ScannerLoadResult:
    if not path.exists():
        return ScannerLoadResult(
            scanner=scanner_name,
            status="missing",
            error=f"{scanner_name} report not found: {path}",
        )
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return ScannerLoadResult(
            scanner=scanner_name,
            status="invalid_json",
            error=f"Failed to parse {scanner_name} JSON ({path}): {exc}",
        )
    try:
        findings = parse_trivy_payload(payload)
    except ValueError as exc:
        return ScannerLoadResult(
            scanner=scanner_name,
            status="invalid_schema",
            error=str(exc),
        )
    return ScannerLoadResult(scanner=scanner_name, status="ok", findings=findings)


def parse_pip_audit_payload(payload: Any) -> list[dict[str, Any]]:
    if not isinstance(payload, dict) or not isinstance(
        payload.get("dependencies"), list
    ):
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
                    category="sca",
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


def parse_sarif_payload(
    payload: Any,
    scanner_label: str = "Semgrep",
    default_category: str = "sast",
) -> list[dict[str, Any]]:
    if not isinstance(payload, dict) or not isinstance(payload.get("runs"), list):
        raise ValueError("SARIF report must be a JSON object containing a 'runs' list.")

    findings: list[dict[str, Any]] = []
    for run in payload["runs"]:
        if not isinstance(run, dict):
            continue
        driver = (run.get("tool") or {}).get("driver") or {}
        tool_name = str(driver.get("name") or scanner_label)
        rule_index: dict[str, dict[str, Any]] = {}
        for rule in driver.get("rules") or []:
            if isinstance(rule, dict) and rule.get("id"):
                rule_index[str(rule["id"])] = rule

        for res in run.get("results") or []:
            if not isinstance(res, dict):
                continue
            rule_id = str(res.get("ruleId") or "SAST-RULE")
            rule_meta = rule_index.get(rule_id, {})
            props = rule_meta.get("properties") or {}
            res_props = res.get("properties") or {}

            # Severity resolution: security-severity numeric CVSS -> explicit -> SARIF level.
            cvss_score: float | None = None
            raw_sec_sev = (
                res_props.get("security-severity") or props.get("security-severity")
            )
            if raw_sec_sev is not None:
                try:
                    cvss_score = float(raw_sec_sev)
                except (TypeError, ValueError):
                    cvss_score = None

            if cvss_score is not None:
                severity = _cvss_to_severity(cvss_score)
            else:
                level = str(res.get("level") or "warning").lower()
                severity = (
                    "high"
                    if level == "error"
                    else "medium"
                    if level == "warning"
                    else "low"
                )

            cwe = ""
            for tag in [*(props.get("tags") or []), *(res_props.get("tags") or [])]:
                tag_str = str(tag).upper()
                if "CWE-" in tag_str:
                    idx = tag_str.index("CWE-")
                    cwe = tag_str[idx:].split(":")[0].split("/")[0]
                    break

            file_path = ""
            line_number: int | None = None
            locations = res.get("locations") or []
            if locations and isinstance(locations[0], dict):
                phys = locations[0].get("physicalLocation") or {}
                file_path = str(
                    (phys.get("artifactLocation") or {}).get("uri") or ""
                )
                region = phys.get("region") or {}
                if isinstance(region.get("startLine"), int) and region["startLine"] > 0:
                    line_number = int(region["startLine"])

            msg = str((res.get("message") or {}).get("text") or "")
            short_desc = str(
                (rule_meta.get("shortDescription") or {}).get("text") or ""
            )
            findings.append(
                normalize_finding(
                    source=tool_name,
                    category=default_category,
                    vulnerability_id=rule_id,
                    package=file_path or "source",
                    installed="source",
                    fixed="Code fix required",
                    severity=severity,
                    title=short_desc or msg or rule_id,
                    url=str(rule_meta.get("helpUri") or ""),
                    target=file_path,
                    file_path=file_path,
                    line_number=line_number,
                    cvss_score=cvss_score,
                    cwe=cwe,
                    action_override=msg or f"Fix {rule_id} in {file_path or 'source'}.",
                    fix_available_override=True,
                )
            )
    return findings


def load_sarif_report(
    path: Path,
    scanner_name: str = "semgrep",
    default_category: str = "sast",
) -> ScannerLoadResult:
    if not path.exists():
        return ScannerLoadResult(
            scanner=scanner_name,
            status="missing",
            error=f"{scanner_name} SARIF report not found: {path}",
        )
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return ScannerLoadResult(
            scanner=scanner_name,
            status="invalid_json",
            error=f"Failed to parse {scanner_name} SARIF JSON ({path}): {exc}",
        )
    try:
        findings = parse_sarif_payload(
            payload,
            scanner_label=scanner_name,
            default_category=default_category,
        )
    except ValueError as exc:
        return ScannerLoadResult(
            scanner=scanner_name,
            status="invalid_schema",
            error=str(exc),
        )
    return ScannerLoadResult(scanner=scanner_name, status="ok", findings=findings)


def parse_gitleaks_payload(payload: Any) -> list[dict[str, Any]]:
    if not isinstance(payload, list):
        raise ValueError("Gitleaks report must be a JSON array of findings.")

    findings: list[dict[str, Any]] = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        rule_id = str(item.get("RuleID") or "GITLEAKS-SECRET")
        file_path = str(item.get("File") or "unknown-file")
        start_line = item.get("StartLine")
        description = str(
            item.get("Description") or f"Hardcoded secret detected ({rule_id})"
        )
        # Never copy raw `Secret` or `Match` fields into normalized outputs.
        findings.append(
            normalize_finding(
                source="Gitleaks",
                category="secrets",
                vulnerability_id=rule_id,
                package=file_path,
                installed="source",
                fixed="Revoke & Remove",
                severity="critical",
                title=description,
                target=file_path,
                file_path=file_path,
                line_number=(
                    int(start_line)
                    if isinstance(start_line, int) and start_line > 0
                    else None
                ),
                cwe="CWE-798",
                fix_available_override=True,
            )
        )
    return findings


def load_gitleaks_report(path: Path) -> ScannerLoadResult:
    if not path.exists():
        return ScannerLoadResult(
            scanner="gitleaks",
            status="missing",
            error=f"Gitleaks report not found: {path}",
        )
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return ScannerLoadResult(
            scanner="gitleaks",
            status="invalid_json",
            error=f"Failed to parse Gitleaks JSON ({path}): {exc}",
        )
    try:
        findings = parse_gitleaks_payload(payload)
    except ValueError as exc:
        return ScannerLoadResult(
            scanner="gitleaks",
            status="invalid_schema",
            error=str(exc),
        )
    return ScannerLoadResult(scanner="gitleaks", status="ok", findings=findings)


def _merge_finding(
    existing: dict[str, Any], incoming: dict[str, Any]
) -> dict[str, Any]:
    merged = dict(existing)

    sources = [s.strip() for s in existing["source"].split(",") if s.strip()]
    for src in [s.strip() for s in incoming["source"].split(",") if s.strip()]:
        if src not in sources:
            sources.append(src)
    merged["source"] = ", ".join(sources)

    if SEVERITY_ORDER[incoming["severity"]] < SEVERITY_ORDER[existing["severity"]]:
        merged["severity"] = incoming["severity"]

    alias_set: set[str] = set()
    for item in (existing, incoming):
        if item.get("aliases"):
            alias_set.update(
                a.strip() for a in str(item["aliases"]).split(",") if a.strip()
            )
        orig = str(item.get("original_id", "")).strip().upper()
        if orig and orig != merged["id"]:
            alias_set.add(orig)
    alias_set.discard(merged["id"])
    if alias_set:
        merged["aliases"] = ", ".join(sorted(alias_set))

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
        if (
            existing.get("cvss_score") is None
            or incoming["cvss_score"] > existing["cvss_score"]
        ):
            merged["cvss_score"] = incoming["cvss_score"]
    if not existing.get("target") and incoming.get("target"):
        merged["target"] = incoming["target"]
    if not existing.get("cwe") and incoming.get("cwe"):
        merged["cwe"] = incoming["cwe"]

    return merged


def deduplicate_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    unique: dict[tuple[str, str, str], dict[str, Any]] = {}
    for finding in findings:
        category = str(finding.get("category", "sca")).lower()
        if category in {"sast", "iac", "secrets"}:
            key = (
                finding["id"].upper(),
                str(finding.get("file_path") or finding["package"]).lower(),
                str(finding.get("line_number") or ""),
            )
        else:
            key = (finding["id"].upper(), finding["package"].lower(), "")
        existing = unique.get(key)
        if existing is None:
            unique[key] = dict(finding)
        else:
            unique[key] = _merge_finding(existing, finding)
    return sorted(
        unique.values(),
        key=lambda item: (
            SEVERITY_ORDER[item["severity"]],
            item.get("category", "sca"),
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

    headers = ("SEVERITY", "CATEGORY", "ID", "TARGET/PKG", "FIXED", "SOURCE")
    rows = [
        (
            item["severity"].upper(),
            str(item.get("category", "sca")).upper(),
            item["id"],
            item.get("file_path") or item["package"],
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
            tags = ["security", item["severity"], item.get("category", "sca")]
            if item.get("cwe"):
                tags.append(f"external/cwe/{item['cwe'].lower()}")
            rule: dict[str, Any] = {
                "id": rule_id,
                "shortDescription": {"text": item["title"][:200]},
                "properties": {
                    "tags": tags,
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

        artifact_uri = (
            item.get("file_path") or item.get("target") or "requirements/base.txt"
        )
        start_line = int(item.get("line_number") or 1)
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
                            "region": {"startLine": start_line},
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

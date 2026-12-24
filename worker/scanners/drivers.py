import sys
from pathlib import Path
from typing import Any

from sentinelci_core.normalizer import (
    ScannerLoadResult,
    deduplicate_findings,
    load_gitleaks_report,
    load_pip_audit_report,
    load_sarif_report,
    load_trivy_report,
)
from worker.scanners.base import ScannerDriver, ScannerExecutionResult


class TrivyImageScanner(ScannerDriver):
    name = "trivy"
    category = "container"

    def build_command(self, target: str, output_path: Path) -> list[str]:
        return [
            "trivy",
            "image",
            "--format",
            "json",
            "--vuln-type",
            "os,library",
            "--severity",
            "CRITICAL,HIGH,MEDIUM,LOW",
            "--output",
            str(output_path),
            target,
        ]

    def parse_output(self, output_path: Path) -> ScannerLoadResult:
        return load_trivy_report(output_path, scanner_name=self.name)


class TrivyFsScanner(ScannerDriver):
    name = "trivy-fs"
    category = "sca"

    def build_command(self, target: str, output_path: Path) -> list[str]:
        return [
            "trivy",
            "fs",
            "--format",
            "json",
            "--scanners",
            "vuln,misconfig,secret",
            "--severity",
            "CRITICAL,HIGH,MEDIUM,LOW",
            "--output",
            str(output_path),
            target,
        ]

    def parse_output(self, output_path: Path) -> ScannerLoadResult:
        return load_trivy_report(output_path, scanner_name=self.name)


class TrivyConfigScanner(ScannerDriver):
    name = "trivy-iac"
    category = "iac"

    def build_command(self, target: str, output_path: Path) -> list[str]:
        return [
            "trivy",
            "config",
            "--format",
            "json",
            "--severity",
            "CRITICAL,HIGH,MEDIUM,LOW",
            "--output",
            str(output_path),
            target,
        ]

    def parse_output(self, output_path: Path) -> ScannerLoadResult:
        return load_trivy_report(output_path, scanner_name=self.name)


class SemgrepScanner(ScannerDriver):
    name = "semgrep"
    category = "sast"

    def __init__(self, ruleset: str = "p/default") -> None:
        self.ruleset = ruleset

    def build_command(self, target: str, output_path: Path) -> list[str]:
        return [
            "semgrep",
            "scan",
            "--config",
            self.ruleset,
            "--sarif",
            "--output",
            str(output_path),
            "--no-git-ignore",
            target,
        ]

    def parse_output(self, output_path: Path) -> ScannerLoadResult:
        return load_sarif_report(
            output_path, scanner_name=self.name, default_category="sast"
        )


class GitleaksScanner(ScannerDriver):
    name = "gitleaks"
    category = "secrets"

    def build_command(self, target: str, output_path: Path) -> list[str]:
        return [
            "gitleaks",
            "detect",
            "--no-git",
            "--source",
            target,
            "--report-format",
            "json",
            "--report-path",
            str(output_path),
            "--exit-code",
            "0",
        ]

    def parse_output(self, output_path: Path) -> ScannerLoadResult:
        return load_gitleaks_report(output_path)


class PipAuditScanner(ScannerDriver):
    name = "pip-audit"
    category = "sca"

    def build_command(self, target: str, output_path: Path) -> list[str]:
        return [
            sys.executable,
            "-m",
            "pip_audit",
            "-r",
            target,
            "--format",
            "json",
            "--output",
            str(output_path),
        ]

    def parse_output(self, output_path: Path) -> ScannerLoadResult:
        return load_pip_audit_report(output_path)


class UnifiedScannerRunner:
    """Executes configured scanner drivers and returns unified deduplicated findings."""

    def __init__(self, drivers: list[tuple[ScannerDriver, str]]) -> None:
        self.drivers = drivers

    def run_all(
        self,
        output_dir: Path,
        cwd: Path | None = None,
        timeout_seconds: int = 300,
    ) -> dict[str, Any]:
        output_dir.mkdir(parents=True, exist_ok=True)
        executions: list[ScannerExecutionResult] = []
        load_results: list[ScannerLoadResult] = []
        raw_findings: list[dict[str, Any]] = []

        for driver, target in self.drivers:
            ext = "sarif" if driver.category == "sast" else "json"
            out_path = output_dir / f"{driver.name}-report.{ext}"
            exec_res = driver.run(
                target=target,
                output_path=out_path,
                cwd=cwd,
                timeout_seconds=timeout_seconds,
            )
            executions.append(exec_res)
            load_results.append(exec_res.load_result)
            raw_findings.extend(exec_res.load_result.findings)

        unified = deduplicate_findings(raw_findings)
        return {
            "findings": unified,
            "scanner_results": load_results,
            "executions": executions,
        }

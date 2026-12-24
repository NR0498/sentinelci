import subprocess
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path

from sentinelci_core.normalizer import ScannerLoadResult


@dataclass
class ScannerExecutionResult:
    scanner: str
    category: str
    load_result: ScannerLoadResult
    exit_code: int | None = None
    output_path: Path | None = None
    duration_ms: int = 0
    command: list[str] = field(default_factory=list)


def run_scanner_subprocess(
    cmd: list[str],
    cwd: Path | None = None,
    timeout_seconds: int = 300,
) -> tuple[int, str, str, int]:
    """Execute a scanner binary safely without shell interpolation (shell=False)."""
    start = time.monotonic()
    completed = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        shell=False,
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        check=False,
    )
    elapsed_ms = int((time.monotonic() - start) * 1000)
    return completed.returncode, completed.stdout, completed.stderr, elapsed_ms


class ScannerDriver(ABC):
    name: str
    category: str

    @abstractmethod
    def build_command(self, target: str, output_path: Path) -> list[str]:
        raise NotImplementedError

    @abstractmethod
    def parse_output(self, output_path: Path) -> ScannerLoadResult:
        raise NotImplementedError

    def run(
        self,
        target: str,
        output_path: Path,
        cwd: Path | None = None,
        timeout_seconds: int = 300,
    ) -> ScannerExecutionResult:
        cmd = self.build_command(target, output_path)
        try:
            exit_code, _stdout, stderr, duration_ms = run_scanner_subprocess(
                cmd, cwd=cwd, timeout_seconds=timeout_seconds
            )
        except FileNotFoundError as exc:
            return ScannerExecutionResult(
                scanner=self.name,
                category=self.category,
                load_result=ScannerLoadResult(
                    scanner=self.name,
                    status="error",
                    error=f"Scanner binary not found for '{self.name}': {exc}",
                ),
                command=cmd,
            )
        except subprocess.TimeoutExpired:
            return ScannerExecutionResult(
                scanner=self.name,
                category=self.category,
                load_result=ScannerLoadResult(
                    scanner=self.name,
                    status="error",
                    error=(
                        f"Scanner '{self.name}' timed out after "
                        f"{timeout_seconds}s."
                    ),
                ),
                command=cmd,
            )

        load_res = self.parse_output(output_path)
        if not load_res.ok and stderr:
            load_res.error = f"{load_res.error} (stderr: {stderr.strip()[:200]})"
        return ScannerExecutionResult(
            scanner=self.name,
            category=self.category,
            load_result=load_res,
            exit_code=exit_code,
            output_path=output_path,
            duration_ms=duration_ms,
            command=cmd,
        )

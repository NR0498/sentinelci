import os
import subprocess
import sys
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path

from worker.sandbox.policy import SandboxPolicy, SandboxSecurityError


@dataclass(frozen=True)
class StepExecutionResult:
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool = False


class SandboxDriver(ABC):
    @abstractmethod
    def execute_step(
        self,
        image: str,
        command: str,
        workspace_dir: Path,
        env: dict[str, str] | None = None,
        timeout_seconds: int | None = None,
    ) -> StepExecutionResult:
        raise NotImplementedError


class ContainerSandboxDriver(SandboxDriver):
    """Hardened ephemeral gVisor/Kata container executor with strict cgroups & seccomp."""

    def __init__(self, policy: SandboxPolicy | None = None) -> None:
        self.policy = policy or SandboxPolicy()
        self.policy.validate()

    def build_run_command(
        self,
        container_name: str,
        image: str,
        command: str,
        workspace_dir: Path,
        env: dict[str, str] | None = None,
    ) -> list[str]:
        self.policy.validate()
        cmd = [
            "docker",
            "run",
            "--rm",
            "--name",
            container_name,
            "--user",
            f"{self.policy.run_as_uid}:{self.policy.run_as_gid}",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--read-only",
            "--tmpfs",
            f"/tmp:rw,noexec,nosuid,size={self.policy.tmpfs_size_mb}m",
            "--cpus",
            str(self.policy.cpu_limit),
            "--memory",
            f"{self.policy.memory_limit_mb}m",
            "--memory-swap",
            f"{self.policy.memory_limit_mb}m",
            "--pids-limit",
            str(self.policy.pids_limit),
            "--network",
            self.policy.network_mode,
            "-v",
            f"{workspace_dir.resolve()}:/workspace:rw",
            "-w",
            "/workspace",
        ]
        if self.policy.runtime != "runc-local-dev":
            cmd.extend(["--runtime", self.policy.runtime])

        seccomp = Path(self.policy.seccomp_profile_path)
        if seccomp.exists():
            cmd.extend(["--security-opt", f"seccomp={seccomp.resolve()}"])

        if self.policy.egress_proxy_url:
            cmd.extend(
                [
                    "-e",
                    f"HTTP_PROXY={self.policy.egress_proxy_url}",
                    "-e",
                    f"HTTPS_PROXY={self.policy.egress_proxy_url}",
                    "-e",
                    "NO_PROXY=",
                ]
            )

        for key, value in sorted((env or {}).items()):
            cmd.extend(["-e", f"{key}={value}"])

        cmd.extend([image, "sh", "-eu", "-c", command])
        return cmd

    def execute_step(
        self,
        image: str,
        command: str,
        workspace_dir: Path,
        env: dict[str, str] | None = None,
        timeout_seconds: int | None = None,
    ) -> StepExecutionResult:
        effective_timeout = min(
            timeout_seconds or self.policy.timeout_seconds,
            self.policy.timeout_seconds,
        )
        container_name = f"sci-job-{uuid.uuid4().hex[:12]}"
        cmd = self.build_run_command(
            container_name=container_name,
            image=image,
            command=command,
            workspace_dir=workspace_dir,
            env=env,
        )
        try:
            proc = subprocess.run(
                cmd,
                shell=False,
                capture_output=True,
                text=True,
                timeout=effective_timeout,
                check=False,
            )
            return StepExecutionResult(
                exit_code=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
                timed_out=False,
            )
        except subprocess.TimeoutExpired as exc:
            subprocess.run(
                ["docker", "rm", "-f", container_name],
                shell=False,
                capture_output=True,
                check=False,
            )
            return StepExecutionResult(
                exit_code=124,
                stdout=(exc.stdout or "") if isinstance(exc.stdout, str) else "",
                stderr=(
                    f"Step exceeded wall-clock timeout ({effective_timeout}s) "
                    "and sandbox was terminated.\n"
                ),
                timed_out=True,
            )


class KanikoBuildDriver:
    """Rootless container image builder using Kaniko (zero Docker socket mount)."""

    KANIKO_IMAGE = "gcr.io/kaniko-project/executor:v1.23.2"

    @classmethod
    def build_command(
        cls,
        context_dir: Path,
        dockerfile: str,
        destination_ref: str,
        digest_file: str = "/workspace/image-digest.txt",
        no_push: bool = False,
    ) -> list[str]:
        if "docker.sock" in str(context_dir):
            raise SandboxSecurityError("Docker socket path forbidden in Kaniko context.")
        cmd = [
            "docker",
            "run",
            "--rm",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "-v",
            f"{context_dir.resolve()}:/workspace:ro",
            cls.KANIKO_IMAGE,
            "--context=/workspace",
            f"--dockerfile=/workspace/{dockerfile}",
            f"--destination={destination_ref}",
            f"--digest-file={digest_file}",
            "--reproducible",
        ]
        if no_push:
            cmd.append("--no-push")
        return cmd


class SubprocessSandboxDriver(SandboxDriver):
    """Local/test-only ephemeral-directory executor with stripped env & timeout."""

    def execute_step(
        self,
        image: str,
        command: str,
        workspace_dir: Path,
        env: dict[str, str] | None = None,
        timeout_seconds: int | None = None,
    ) -> StepExecutionResult:
        safe_env = {
            "PATH": os.environ.get("PATH", ""),
            "PYTHONUNBUFFERED": "1",
            "TEMP": str(workspace_dir),
            "TMP": str(workspace_dir),
            **(env or {}),
        }
        if os.name == "nt" and os.environ.get("SYSTEMROOT"):
            safe_env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
        timeout = max(1, int(timeout_seconds or 30))
        if command.startswith("PY:"):
            argv = [sys.executable, "-c", command[3:]]
        elif os.name == "nt":
            argv = [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                command,
            ]
        else:
            argv = ["sh", "-eu", "-c", command]

        try:
            proc = subprocess.run(
                argv,
                cwd=str(workspace_dir),
                env=safe_env,
                shell=False,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            return StepExecutionResult(
                exit_code=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
                timed_out=False,
            )
        except subprocess.TimeoutExpired:
            return StepExecutionResult(
                exit_code=124,
                stdout="",
                stderr=f"Step exceeded timeout ({timeout}s).\n",
                timed_out=True,
            )

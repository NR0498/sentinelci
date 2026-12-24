from dataclasses import dataclass, field
from pathlib import Path

ALLOWED_RUNTIMES = frozenset({"runsc", "kata-runtime", "kata-fc", "runc-local-dev"})
FORBIDDEN_MOUNT_PREFIXES = (
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/etc/shadow",
    "/etc/passwd",
    "/proc",
    "/sys",
    "/dev",
)


class SandboxSecurityError(ValueError):
    """Raised when a sandbox configuration violates non-negotiable isolation rules."""


@dataclass(frozen=True)
class SandboxPolicy:
    runtime: str = "runsc"  # gVisor by default; kata-runtime / kata-fc for microVMs
    run_as_uid: int = 10001
    run_as_gid: int = 10001
    drop_all_capabilities: bool = True
    no_new_privileges: bool = True
    read_only_rootfs: bool = True
    tmpfs_size_mb: int = 256
    cpu_limit: float = 1.0
    memory_limit_mb: int = 2048
    pids_limit: int = 256
    disk_quota_mb: int = 5120
    timeout_seconds: int = 600
    network_mode: str = "none"
    egress_proxy_url: str | None = None
    seccomp_profile_path: str = "infra/sandbox/seccomp-default.json"
    extra_mounts: tuple[str, ...] = field(default_factory=tuple)

    def validate(self) -> None:
        if self.runtime not in ALLOWED_RUNTIMES:
            raise SandboxSecurityError(
                f"Unsupported sandbox runtime '{self.runtime}'. "
                f"Allowed: {sorted(ALLOWED_RUNTIMES)}."
            )
        if self.run_as_uid <= 0 or self.run_as_gid <= 0:
            raise SandboxSecurityError(
                "Sandbox containers must run as non-root UID/GID (> 0)."
            )
        if not self.drop_all_capabilities:
            raise SandboxSecurityError(
                "Sandbox must drop all Linux capabilities (--cap-drop=ALL)."
            )
        if not self.no_new_privileges:
            raise SandboxSecurityError(
                "Sandbox must enforce no-new-privileges."
            )
        if not self.read_only_rootfs:
            raise SandboxSecurityError(
                "Sandbox must mount root filesystem read-only."
            )
        if self.cpu_limit <= 0 or self.cpu_limit > 16:
            raise SandboxSecurityError("cpu_limit must be in (0, 16].")
        if self.memory_limit_mb < 64 or self.memory_limit_mb > 16384:
            raise SandboxSecurityError("memory_limit_mb must be in [64, 16384].")
        if self.pids_limit < 16 or self.pids_limit > 2048:
            raise SandboxSecurityError("pids_limit must be in [16, 2048].")
        if self.timeout_seconds < 5 or self.timeout_seconds > 3600:
            raise SandboxSecurityError("timeout_seconds must be in [5, 3600].")
        if self.network_mode == "host":
            raise SandboxSecurityError(
                "Host network mode is forbidden for user job sandboxes."
            )

        for mount in self.extra_mounts:
            host_path = mount.split(":", 1)[0].strip()
            normalized = Path(host_path).as_posix()
            if normalized == "/" or any(
                normalized == bad or normalized.startswith(bad + "/")
                for bad in FORBIDDEN_MOUNT_PREFIXES
            ):
                raise SandboxSecurityError(
                    f"Forbidden host mount path in sandbox: '{host_path}'."
                )

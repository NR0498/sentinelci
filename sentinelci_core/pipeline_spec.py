import re
from collections import deque
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


MAX_JOBS_PER_PIPELINE = 25
MAX_STEPS_PER_JOB = 30
MAX_TIMEOUT_MINUTES = 60
MAX_RETRIES_PER_JOB = 3

_JOB_KEY_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_-]{0,63}$")
_IMAGE_REF_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._/:@-]{0,254}$")

DEFAULT_MANDATORY_SCANNERS = ("trivy", "pip-audit")


class PipelineSpecError(ValueError):
    """Raised when a .sentinelci.yml pipeline specification fails validation."""


class PushTriggerSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    branches: list[str] = Field(default_factory=lambda: ["main"])


class PullRequestTriggerSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    branches: list[str] = Field(default_factory=lambda: ["main"])


class TriggersSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    push: PushTriggerSpec | None = None
    pull_request: PullRequestTriggerSpec | None = None
    manual: bool = True


class SecurityHookSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fail_closed: bool = True
    mandatory_scanners: list[str] = Field(
        default_factory=lambda: list(DEFAULT_MANDATORY_SCANNERS)
    )

    @field_validator("fail_closed")
    @classmethod
    def enforce_fail_closed(cls, value: bool) -> bool:
        if not value:
            raise ValueError(
                "Organization guardrail: security.fail_closed cannot be disabled."
            )
        return value


class StepSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=120)
    run: str = Field(min_length=1, max_length=8000)
    timeout_seconds: int = Field(default=600, ge=5, le=3600)


class JobSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=120)
    image: str = Field(default="python:3.11-slim", min_length=1, max_length=255)
    needs: list[str] = Field(default_factory=list)
    steps: list[StepSpec] = Field(min_length=1, max_length=MAX_STEPS_PER_JOB)
    timeout_minutes: int = Field(default=15, ge=1, le=MAX_TIMEOUT_MINUTES)
    retries: int = Field(default=0, ge=0, le=MAX_RETRIES_PER_JOB)
    artifacts: list[str] = Field(default_factory=list, max_length=20)
    environment: str | None = Field(default=None, min_length=1, max_length=64)
    privileged: bool = False
    mount_docker_socket: bool = False

    @field_validator("image")
    @classmethod
    def validate_image(cls, value: str) -> str:
        cleaned = value.strip()
        if not _IMAGE_REF_RE.fullmatch(cleaned) or ".." in cleaned:
            raise ValueError(f"Invalid container image reference: '{value}'.")
        return cleaned

    @field_validator("privileged")
    @classmethod
    def forbid_privileged(cls, value: bool) -> bool:
        if value:
            raise ValueError(
                "Security guardrail: privileged containers are forbidden."
            )
        return value

    @field_validator("mount_docker_socket")
    @classmethod
    def forbid_docker_socket(cls, value: bool) -> bool:
        if value:
            raise ValueError(
                "Security guardrail: mounting /var/run/docker.sock is forbidden."
            )
        return value


class PipelineSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: Literal[1]
    name: str = Field(default="SentinelCI Pipeline", min_length=1, max_length=120)
    triggers: TriggersSpec = Field(default_factory=TriggersSpec)
    security: SecurityHookSpec = Field(default_factory=SecurityHookSpec)
    jobs: dict[str, JobSpec] = Field(min_length=1)

    @model_validator(mode="after")
    def validate_dag_and_guardrails(self) -> "PipelineSpec":
        if len(self.jobs) > MAX_JOBS_PER_PIPELINE:
            raise ValueError(
                f"Pipeline defines {len(self.jobs)} jobs; maximum allowed is "
                f"{MAX_JOBS_PER_PIPELINE}."
            )

        for job_key, job in self.jobs.items():
            if not _JOB_KEY_RE.fullmatch(job_key):
                raise ValueError(
                    f"Invalid job key '{job_key}'. Must match ^[a-zA-Z][a-zA-Z0-9_-]{{0,63}}$."
                )
            seen_needs: set[str] = set()
            for dep in job.needs:
                if dep == job_key:
                    raise ValueError(f"Job '{job_key}' cannot depend on itself.")
                if dep not in self.jobs:
                    raise ValueError(
                        f"Job '{job_key}' references unknown dependency '{dep}'."
                    )
                if dep in seen_needs:
                    raise ValueError(
                        f"Job '{job_key}' lists duplicate dependency '{dep}'."
                    )
                seen_needs.add(dep)

        # Verify DAG acyclicity via Kahn's topological sort.
        self.topological_layers()
        return self

    def topological_layers(self) -> list[list[str]]:
        in_degree: dict[str, int] = {
            key: len(job.needs) for key, job in self.jobs.items()
        }
        dependents: dict[str, list[str]] = {key: [] for key in self.jobs}
        for key, job in self.jobs.items():
            for dep in job.needs:
                dependents[dep].append(key)

        ready = deque(sorted(k for k, deg in in_degree.items() if deg == 0))
        layers: list[list[str]] = []
        visited = 0

        while ready:
            layer = list(ready)
            ready.clear()
            layers.append(layer)
            visited += len(layer)
            next_ready: list[str] = []
            for node in layer:
                for child in dependents[node]:
                    in_degree[child] -= 1
                    if in_degree[child] == 0:
                        next_ready.append(child)
            ready.extend(sorted(next_ready))

        if visited != len(self.jobs):
            cycle_nodes = sorted(k for k, deg in in_degree.items() if deg > 0)
            raise ValueError(
                f"Cyclic job dependency detected involving: {', '.join(cycle_nodes)}."
            )
        return layers


def parse_pipeline_yaml(
    raw_yaml: str,
    org_mandatory_scanners: list[str] | None = None,
) -> PipelineSpec:
    if not raw_yaml or not raw_yaml.strip():
        raise PipelineSpecError("Pipeline YAML configuration cannot be empty.")

    try:
        parsed: Any = yaml.safe_load(raw_yaml)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        if mark is not None:
            raise PipelineSpecError(
                f"YAML syntax error at line {mark.line + 1}, column {mark.column + 1}: "
                f"{getattr(exc, 'problem', str(exc))}"
            ) from exc
        raise PipelineSpecError(f"YAML syntax error: {exc}") from exc

    if not isinstance(parsed, dict):
        raise PipelineSpecError("Pipeline configuration root must be a YAML mapping.")

    try:
        spec = PipelineSpec.model_validate(parsed)
    except Exception as exc:
        raise PipelineSpecError(str(exc)) from exc

    required = set(org_mandatory_scanners or DEFAULT_MANDATORY_SCANNERS)
    configured = {s.strip().lower() for s in spec.security.mandatory_scanners}
    missing = sorted(required - configured)
    if missing:
        raise PipelineSpecError(
            "Organization security policy violation: cannot disable mandatory "
            f"scanner(s): {', '.join(missing)}."
        )

    return spec


def export_pipeline_json_schema() -> dict[str, Any]:
    return PipelineSpec.model_json_schema()

import re
import uuid
from datetime import datetime
from typing import Any, Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field, field_validator

T = TypeVar("T")

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$|^[a-z0-9]{1,2}$")


class PaginatedResponse(BaseModel, Generic[T]):
    items: list[T]
    total: int
    limit: int
    offset: int


class HealthRead(BaseModel):
    status: str


class ReadinessRead(BaseModel):
    status: str
    database: str
    storage: str


class OrganizationCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    slug: str = Field(min_length=1, max_length=64)

    @field_validator("slug")
    @classmethod
    def validate_slug(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not _SLUG_RE.fullmatch(cleaned):
            raise ValueError(
                "Slug must contain lowercase letters, digits, or hyphens only."
            )
        return cleaned


class OrganizationRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    slug: str
    created_at: datetime
    updated_at: datetime


class ProjectCreate(BaseModel):
    organization_id: uuid.UUID
    name: str = Field(min_length=1, max_length=120)
    slug: str = Field(min_length=1, max_length=64)
    repository_full_name: str = Field(min_length=3, max_length=255)
    default_branch: str = Field(default="main", min_length=1, max_length=120)
    description: str = Field(default="", max_length=1000)

    @field_validator("slug")
    @classmethod
    def validate_slug(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not _SLUG_RE.fullmatch(cleaned):
            raise ValueError(
                "Slug must contain lowercase letters, digits, or hyphens only."
            )
        return cleaned


class ProjectUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    repository_full_name: str | None = Field(default=None, min_length=3, max_length=255)
    default_branch: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=1000)
    is_active: bool | None = None


class ProjectRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    organization_id: uuid.UUID
    name: str
    slug: str
    repository_full_name: str
    default_branch: str
    description: str
    is_active: bool
    created_at: datetime
    updated_at: datetime


class SecurityPolicyUpdate(BaseModel):
    max_critical: int = Field(default=0, ge=0, le=1000)
    max_high: int = Field(default=0, ge=0, le=1000)
    max_medium: int | None = Field(default=None, ge=0, le=10000)
    max_low: int | None = Field(default=None, ge=0, le=10000)
    min_coverage_percent: float = Field(default=0.0, ge=0.0, le=100.0)
    block_on_unknown: bool = True
    block_on_unfixed: bool = False
    mandatory_scanners: list[str] = Field(default_factory=lambda: ["trivy", "pip-audit"])


class SecurityPolicyRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    project_id: uuid.UUID
    max_critical: int
    max_high: int
    max_medium: int | None
    max_low: int | None
    min_coverage_percent: float
    block_on_unknown: bool
    block_on_unfixed: bool
    mandatory_scanners: list[str]
    created_at: datetime
    updated_at: datetime


class FindingInput(BaseModel):
    advisory_id: str = Field(min_length=1, max_length=128)
    scanner: str = Field(default="Trivy", min_length=1, max_length=64)
    category: Literal["sast", "sca", "container", "secrets", "iac", "unknown"] = "sca"
    severity: Literal["critical", "high", "medium", "low", "unknown"] = "unknown"
    package_name: str = Field(default="", max_length=255)
    installed_version: str = Field(default="", max_length=128)
    fixed_version: str = Field(default="", max_length=128)
    fix_available: bool = False
    file_path: str = Field(default="", max_length=500)
    line_number: int | None = Field(default=None, ge=1)
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    aliases: list[str] = Field(default_factory=list)
    title: str = Field(default="", max_length=1000)
    url: str = Field(default="", max_length=1000)
    action: str = Field(default="", max_length=1000)


class FindingRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    project_id: uuid.UUID
    run_id: uuid.UUID
    fingerprint: str
    category: str
    scanner: str
    advisory_id: str
    aliases: list[str]
    package_name: str
    installed_version: str
    fixed_version: str
    fix_available: bool
    file_path: str
    line_number: int | None
    severity: str
    cvss_score: float | None
    title: str
    url: str
    action: str
    status: str
    created_at: datetime


class WaiverCreate(BaseModel):
    approved_by: str = Field(min_length=1, max_length=120)
    reason: str = Field(min_length=5, max_length=1000)
    expires_at: datetime


class WaiverRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    project_id: uuid.UUID
    finding_id: uuid.UUID | None
    fingerprint: str
    approved_by: str
    reason: str
    expires_at: datetime
    revoked_at: datetime | None
    created_at: datetime


class PipelineRunCreate(BaseModel):
    trigger_event: str = Field(default="manual", min_length=1, max_length=64)
    branch: str = Field(default="main", min_length=1, max_length=120)
    commit_sha: str = Field(default="", max_length=64)
    actor: str = Field(default="api-user", min_length=1, max_length=120)
    trust_level: Literal["trusted", "untrusted_fork"] = "trusted"
    status: Literal[
        "queued", "running", "passed", "failed", "cancelled", "timed_out"
    ] | None = None
    tests_status: str = Field(default="pending", max_length=32)
    lint_status: str = Field(default="pending", max_length=32)
    coverage_percent: float = Field(default=0.0, ge=0.0, le=100.0)
    evidence_complete: bool = False
    findings: list[FindingInput] = Field(default_factory=list)
    raw_result: dict[str, Any] = Field(default_factory=dict)


class PipelineRunRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    project_id: uuid.UUID
    run_number: int
    trigger_event: str
    branch: str
    commit_sha: str
    actor: str
    trust_level: str
    status: str
    security_status: str
    security_score: int
    coverage_percent: float
    tests_status: str
    lint_status: str
    gate_passed: bool
    gate_reasons: list[str]
    evidence_complete: bool
    started_at: datetime | None
    finished_at: datetime | None
    created_at: datetime
    updated_at: datetime


class TrendPoint(BaseModel):
    run_id: uuid.UUID
    run_number: int
    created_at: datetime
    status: str
    score: int
    coverage: float
    critical: int
    high: int
    medium: int
    low: int


class ProjectTrendsRead(BaseModel):
    project_id: uuid.UUID
    points: list[TrendPoint]


class ArtifactRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    project_id: uuid.UUID | None
    run_id: uuid.UUID | None
    object_key: str
    bucket: str
    filename: str
    content_type: str
    size_bytes: int
    sha256: str
    analysis_status: str
    analysis_score: int | None
    analysis_json: dict[str, Any]
    s3_uri: str
    sns_message_id: str | None
    created_at: datetime


class ArtifactDownloadUrlRead(BaseModel):
    artifact_id: uuid.UUID
    download_url: str
    expires_in_seconds: int
    sha256: str

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class PipelineConfigCreate(BaseModel):
    raw_yaml: str = Field(min_length=1, max_length=65536)


class PipelineConfigRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    project_id: uuid.UUID
    version: int
    raw_yaml: str
    parsed_spec: dict[str, Any]
    is_active: bool
    created_at: datetime


class RunTriggerRequest(BaseModel):
    pipeline_config_id: uuid.UUID | None = None
    trigger_event: str = Field(default="manual", min_length=1, max_length=64)
    branch: str | None = Field(default=None, min_length=1, max_length=120)
    commit_sha: str = Field(default="", max_length=64)
    actor: str = Field(default="api-user", min_length=1, max_length=120)
    trust_level: Literal["trusted", "untrusted_fork"] = "trusted"


class RunApprovalRequest(BaseModel):
    approver: str = Field(min_length=1, max_length=120)
    approver_role: Literal["owner", "admin", "maintainer", "developer", "viewer"]
    environment_name: str | None = Field(default=None, min_length=1, max_length=64)


class PipelineStepRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    job_id: uuid.UUID
    step_index: int
    name: str
    command: str
    timeout_seconds: int
    status: str
    exit_code: int | None
    log_s3_key: str | None
    started_at: datetime | None
    finished_at: datetime | None
    created_at: datetime


class PipelineJobRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    run_id: uuid.UUID
    job_key: str
    name: str
    image: str
    depends_on: list[str]
    environment_name: str | None
    max_retries: int
    timeout_minutes: int
    status: str
    worker_id: str | None
    attempt: int
    lease_expires_at: datetime | None
    started_at: datetime | None
    finished_at: datetime | None
    created_at: datetime
    steps: list[PipelineStepRead] = Field(default_factory=list)


class WorkerClaimRequest(BaseModel):
    worker_id: str = Field(min_length=1, max_length=120)
    lease_seconds: int = Field(default=60, ge=10, le=600)
    max_concurrent_per_project: int = Field(default=4, ge=1, le=50)


class WorkerHeartbeatRequest(BaseModel):
    worker_id: str = Field(min_length=1, max_length=120)
    lease_seconds: int = Field(default=60, ge=10, le=600)


class WorkerCompleteJobRequest(BaseModel):
    worker_id: str = Field(min_length=1, max_length=120)
    outcome: Literal["passed", "failed", "timed_out"]


class LeaseReapRead(BaseModel):
    expired_count: int
    requeued_count: int
    failed_count: int


class StepLogChunkCreate(BaseModel):
    content: str = Field(min_length=1)
    timestamp: str | None = None


class StepLogRead(BaseModel):
    step_id: uuid.UUID
    source: str
    content: str
    log_s3_key: str | None


class EnvironmentCreate(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    branch_pattern: str = Field(default="main", min_length=1, max_length=120)
    requires_approval: bool = False


class EnvironmentRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    project_id: uuid.UUID
    name: str
    branch_pattern: str
    requires_approval: bool
    created_at: datetime
    updated_at: datetime


class CacheEntryRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    organization_id: uuid.UUID
    project_id: uuid.UUID
    trust_scope: str
    cache_key: str
    object_key: str
    size_bytes: int
    sha256: str
    expires_at: datetime
    last_accessed_at: datetime
    created_at: datetime

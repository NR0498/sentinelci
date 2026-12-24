from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime
from typing import Any


class GitProviderError(RuntimeError):
    """Raised when an upstream Git provider API call fails or is misconfigured."""


@dataclass(frozen=True)
class InstallationToken:
    token: str
    expires_at: datetime
    permissions: dict[str, str]


@dataclass(frozen=True)
class RepositoryInfo:
    external_id: str
    full_name: str
    name: str
    default_branch: str
    private: bool
    html_url: str


@dataclass(frozen=True)
class CheckRunAnnotation:
    path: str
    start_line: int
    end_line: int
    annotation_level: str  # "notice" | "warning" | "failure"
    message: str
    title: str


class GitProvider(ABC):
    @abstractmethod
    def mint_installation_token(
        self,
        installation_id: str,
        permissions: dict[str, str] | None = None,
    ) -> InstallationToken:
        raise NotImplementedError

    @abstractmethod
    def list_installation_repositories(
        self,
        installation_id: str,
    ) -> list[RepositoryInfo]:
        raise NotImplementedError

    @abstractmethod
    def create_or_update_check_run(
        self,
        installation_id: str,
        repo_full_name: str,
        head_sha: str,
        name: str,
        status: str,
        conclusion: str | None = None,
        title: str = "",
        summary: str = "",
        annotations: list[CheckRunAnnotation] | None = None,
        external_id: str = "",
        check_run_id: int | None = None,
    ) -> dict[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def upsert_pr_comment(
        self,
        installation_id: str,
        repo_full_name: str,
        pr_number: int,
        body: str,
    ) -> dict[str, Any]:
        raise NotImplementedError

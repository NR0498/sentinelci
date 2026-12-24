import os
import threading
import time
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
import requests

from app.integrations.git.base import (
    CheckRunAnnotation,
    GitProvider,
    GitProviderError,
    InstallationToken,
    RepositoryInfo,
)
from app.observability.resilience import (
    CircuitBreaker,
    CircuitBreakerOpenError,
    retry_with_backoff,
)

PR_COMMENT_MARKER = "<!-- sentinelci-security-summary -->"


def _is_retryable_http_error(exc: Exception) -> bool:
    if isinstance(exc, requests.HTTPError) and exc.response is not None:
        return exc.response.status_code == 429 or exc.response.status_code >= 500
    return isinstance(exc, requests.RequestException)


def _parse_iso_datetime(value: str) -> datetime:
    cleaned = value.replace("Z", "+00:00")
    dt = datetime.fromisoformat(cleaned)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


class GitHubAppProvider(GitProvider):
    """GitHub App integration using RS256 JWTs and short-lived installation tokens."""

    def __init__(
        self,
        app_id: str | None = None,
        private_key_pem: str | None = None,
        api_base_url: str | None = None,
        session: requests.Session | None = None,
        breaker: CircuitBreaker | None = None,
        max_attempts: int = 3,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.app_id = (app_id or os.getenv("GITHUB_APP_ID", "")).strip()
        raw_key = private_key_pem or os.getenv("GITHUB_APP_PRIVATE_KEY", "")
        self.private_key_pem = raw_key.replace("\\n", "\n").strip()
        self.api_base_url = (
            api_base_url or os.getenv("GITHUB_API_URL", "https://api.github.com")
        ).rstrip("/")
        self._session = session or requests.Session()
        self._breaker = breaker or CircuitBreaker(
            service_name="github", failure_threshold=5, recovery_timeout_seconds=30.0
        )
        self._max_attempts = max(1, max_attempts)
        self._sleep_fn = sleep_fn
        self._lock = threading.Lock()
        self._token_cache: dict[tuple[str, str], InstallationToken] = {}

    def _request_json(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        json_body: dict[str, Any] | None = None,
        error_context: str,
    ) -> Any:
        def _do() -> Any:
            fn = getattr(self._session, method.lower())
            kwargs: dict[str, Any] = {"headers": headers, "timeout": 15}
            if json_body is not None:
                kwargs["json"] = json_body
            resp = fn(url, **kwargs)
            resp.raise_for_status()
            return resp.json()

        try:
            return retry_with_backoff(
                _do,
                service_name="github",
                max_attempts=self._max_attempts,
                base_delay_seconds=0.25,
                is_retryable=_is_retryable_http_error,
                breaker=self._breaker,
                sleep_fn=self._sleep_fn,
            )
        except (CircuitBreakerOpenError, requests.RequestException, ValueError) as exc:
            raise GitProviderError(f"{error_context}: {exc}") from exc

    def create_app_jwt(self, now: datetime | None = None) -> str:
        if not self.app_id or not self.private_key_pem:
            raise GitProviderError(
                "GITHUB_APP_ID and GITHUB_APP_PRIVATE_KEY must be configured."
            )
        ts = now or datetime.now(timezone.utc)
        payload = {
            "iat": int((ts - timedelta(seconds=60)).timestamp()),
            "exp": int((ts + timedelta(minutes=9)).timestamp()),
            "iss": self.app_id,
        }
        try:
            return jwt.encode(payload, self.private_key_pem, algorithm="RS256")
        except Exception as exc:
            raise GitProviderError(f"Failed signing GitHub App JWT: {exc}") from exc

    def _app_headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.create_app_jwt()}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    def mint_installation_token(
        self,
        installation_id: str,
        permissions: dict[str, str] | None = None,
    ) -> InstallationToken:
        perm_key = ",".join(
            f"{k}={v}" for k, v in sorted((permissions or {}).items())
        )
        cache_key = (str(installation_id), perm_key)
        now = datetime.now(timezone.utc)

        with self._lock:
            cached = self._token_cache.get(cache_key)
            if cached is not None and cached.expires_at > now + timedelta(seconds=60):
                return cached

        body: dict[str, Any] = {}
        if permissions:
            body["permissions"] = permissions

        url = f"{self.api_base_url}/app/installations/{installation_id}/access_tokens"
        data = self._request_json(
            "POST",
            url,
            headers=self._app_headers(),
            json_body=body or None,
            error_context="Failed minting GitHub installation token",
        )

        token = InstallationToken(
            token=str(data["token"]),
            expires_at=_parse_iso_datetime(str(data["expires_at"])),
            permissions=dict(data.get("permissions") or permissions or {}),
        )
        with self._lock:
            self._token_cache[cache_key] = token
        return token

    def mint_clone_token(self, installation_id: str) -> InstallationToken:
        """Mint a minimal read-only short-lived token strictly for repository cloning."""
        return self.mint_installation_token(
            installation_id=installation_id,
            permissions={"contents": "read"},
        )

    def _installation_headers(
        self,
        installation_id: str,
        permissions: dict[str, str] | None = None,
    ) -> dict[str, str]:
        tok = self.mint_installation_token(installation_id, permissions=permissions)
        return {
            "Authorization": f"Bearer {tok.token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    def list_installation_repositories(
        self,
        installation_id: str,
    ) -> list[RepositoryInfo]:
        url = f"{self.api_base_url}/installation/repositories?per_page=100"
        payload = self._request_json(
            "GET",
            url,
            headers=self._installation_headers(installation_id),
            error_context="Failed listing installation repositories",
        )

        repos: list[RepositoryInfo] = []
        for item in payload.get("repositories", []):
            repos.append(
                RepositoryInfo(
                    external_id=str(item["id"]),
                    full_name=str(item["full_name"]),
                    name=str(item["name"]),
                    default_branch=str(item.get("default_branch") or "main"),
                    private=bool(item.get("private", False)),
                    html_url=str(item.get("html_url") or ""),
                )
            )
        return repos

    @staticmethod
    def build_check_run_payload(
        head_sha: str,
        name: str,
        status: str,
        conclusion: str | None = None,
        title: str = "",
        summary: str = "",
        annotations: list[CheckRunAnnotation] | None = None,
        external_id: str = "",
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "name": name,
            "head_sha": head_sha,
            "status": status,
        }
        if external_id:
            payload["external_id"] = external_id
        if status == "completed" and conclusion:
            payload["conclusion"] = conclusion
            payload["completed_at"] = datetime.now(timezone.utc).isoformat()
        if title or summary or annotations:
            output: dict[str, Any] = {
                "title": title or name,
                "summary": summary or "SentinelCI security and quality evaluation.",
            }
            if annotations:
                output["annotations"] = [
                    {
                        "path": a.path,
                        "start_line": a.start_line,
                        "end_line": a.end_line,
                        "annotation_level": a.annotation_level,
                        "message": a.message,
                        "title": a.title,
                    }
                    for a in annotations[:50]
                ]
            payload["output"] = output
        return payload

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
        payload = self.build_check_run_payload(
            head_sha=head_sha,
            name=name,
            status=status,
            conclusion=conclusion,
            title=title,
            summary=summary,
            annotations=annotations,
            external_id=external_id,
        )
        headers = self._installation_headers(installation_id)
        if check_run_id is not None:
            url = (
                f"{self.api_base_url}/repos/{repo_full_name}"
                f"/check-runs/{check_run_id}"
            )
            return self._request_json(
                "PATCH",
                url,
                headers=headers,
                json_body=payload,
                error_context="Failed publishing GitHub Check Run",
            )
        url = f"{self.api_base_url}/repos/{repo_full_name}/check-runs"
        return self._request_json(
            "POST",
            url,
            headers=headers,
            json_body=payload,
            error_context="Failed publishing GitHub Check Run",
        )

    @staticmethod
    def build_pr_comment_body(result: dict[str, Any]) -> str:
        security = result.get("security", {})
        quality = result.get("quality", {})
        counts = security.get("counts", {})
        gate = security.get("gate", {})
        status_label = "PASSED" if gate.get("passed") else "BLOCKED"
        lines = [
            PR_COMMENT_MARKER,
            f"### SentinelCI Release Gate: **{status_label}**",
            "",
            "| Metric | Value |",
            "|---|---|",
            f"| Security Score | **{security.get('score', 0)}/100** |",
            f"| Coverage | **{quality.get('coverage_percent', 0)}%** |",
            (
                f"| Findings | Critical: `{counts.get('critical', 0)}` · "
                f"High: `{counts.get('high', 0)}` · "
                f"Medium: `{counts.get('medium', 0)}` · "
                f"Low: `{counts.get('low', 0)}` |"
            ),
            "",
        ]
        findings = security.get("findings") or []
        if findings:
            lines.append("#### Top Findings")
            for item in findings[:10]:
                lines.append(
                    f"- **{item.get('id')}** ({str(item.get('severity', '')).upper()}) "
                    f"in `{item.get('package')} {item.get('installed_version')}`: "
                    f"{item.get('action')}"
                )
        else:
            lines.append("No vulnerabilities reported.")
        return "\n".join(lines) + "\n"

    def upsert_pr_comment(
        self,
        installation_id: str,
        repo_full_name: str,
        pr_number: int,
        body: str,
    ) -> dict[str, Any]:
        if PR_COMMENT_MARKER not in body:
            body = f"{PR_COMMENT_MARKER}\n{body}"

        headers = self._installation_headers(installation_id)
        comments_url = (
            f"{self.api_base_url}/repos/{repo_full_name}/issues/{pr_number}/comments"
        )
        comments = self._request_json(
            "GET",
            comments_url,
            headers=headers,
            error_context="Failed upserting PR comment",
        )
        existing_id: int | None = None
        for comment in comments:
            if PR_COMMENT_MARKER in str(comment.get("body", "")):
                existing_id = int(comment["id"])
                break

        if existing_id is not None:
            patch_url = (
                f"{self.api_base_url}/repos/{repo_full_name}"
                f"/issues/comments/{existing_id}"
            )
            return self._request_json(
                "PATCH",
                patch_url,
                headers=headers,
                json_body={"body": body},
                error_context="Failed upserting PR comment",
            )
        return self._request_json(
            "POST",
            comments_url,
            headers=headers,
            json_body={"body": body},
            error_context="Failed upserting PR comment",
        )

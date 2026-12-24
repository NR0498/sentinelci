import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from app.api.v1.integrations import set_github_provider
from app.db.models import GitInstallation, PipelineRun
from app.db.session import SessionLocal, init_db, reset_db_engine
from app.integrations.git.base import CheckRunAnnotation
from app.integrations.git.github import PR_COMMENT_MARKER, GitHubAppProvider
from app.main import app, rate_limiter
from app.services.notification_service import (
    NotificationDeliveryError,
    SSRFBlockedError,
    build_channel_payload,
    deliver_webhook,
    validate_webhook_url,
)
from app.services.webhook_service import compute_github_signature

SAMPLE_PIPELINE = """
version: 1
triggers:
  push:
    branches: [main]
  pull_request:
    branches: [main]
security:
  fail_closed: true
  mandatory_scanners: [trivy, pip-audit]
jobs:
  scan:
    name: Security Scan
    steps:
      - name: Run scan
        run: echo scan
"""


def _generate_test_rsa_pem() -> tuple[str, str]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    pub_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return priv_pem, pub_pem


class _MockResponse:
    def __init__(self, status_code: int, payload: dict | list | None = None) -> None:
        self.status_code = status_code
        self._payload = payload if payload is not None else {}

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def json(self):
        return self._payload


class _FakeGitHubSession:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, dict | None]] = []
        self.comments: list[dict] = []

    def post(self, url, headers=None, json=None, **_kwargs):
        self.calls.append(("POST", url, json))
        if url.endswith("/access_tokens"):
            exp = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
            return _MockResponse(
                201,
                {
                    "token": "ghs_ephemeral_token_123",
                    "expires_at": exp,
                    "permissions": (json or {}).get("permissions", {"contents": "read"}),
                },
            )
        if url.endswith("/check-runs"):
            return _MockResponse(201, {"id": 9001, "status": json["status"]})
        if url.endswith("/comments"):
            comment = {"id": 77, "body": json["body"]}
            self.comments.append(comment)
            return _MockResponse(201, comment)
        return _MockResponse(404)

    def get(self, url, headers=None, **_kwargs):
        self.calls.append(("GET", url, None))
        if "/installation/repositories" in url:
            return _MockResponse(
                200,
                {
                    "repositories": [
                        {
                            "id": 1001,
                            "full_name": "acme-corp/billing-service",
                            "name": "billing-service",
                            "default_branch": "main",
                            "private": True,
                            "html_url": "https://github.com/acme-corp/billing-service",
                        }
                    ]
                },
            )
        if url.endswith("/comments"):
            return _MockResponse(200, list(self.comments))
        return _MockResponse(404)

    def patch(self, url, headers=None, json=None, **_kwargs):
        self.calls.append(("PATCH", url, json))
        if "/issues/comments/" in url:
            self.comments[0]["body"] = json["body"]
            return _MockResponse(200, self.comments[0])
        if "/check-runs/" in url:
            return _MockResponse(200, {"id": 9001, "status": json["status"]})
        return _MockResponse(404)


@pytest.fixture()
def git_client(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "test_git.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    monkeypatch.setenv("DATABASE_URL", db_url)
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "whsec_super_secret_123")
    reset_db_engine(db_url)
    init_db()
    rate_limiter.reset()

    priv_pem, pub_pem = _generate_test_rsa_pem()
    fake_session = _FakeGitHubSession()
    provider = GitHubAppProvider(
        app_id="12345",
        private_key_pem=priv_pem,
        session=fake_session,  # type: ignore[arg-type]
    )
    set_github_provider(provider)

    with TestClient(app) as client:
        reg = client.post(
            "/api/v1/auth/register",
            json={"email": "git@acme.test", "display_name": "Git Admin"},
        ).json()
        client.headers["Authorization"] = f"Bearer {reg['access_token']}"
        yield client, provider, pub_pem, fake_session

    rate_limiter.reset()
    reset_db_engine("sqlite:///:memory:")


def test_github_app_jwt_token_caching_repo_discovery_and_import(git_client):
    client, provider, pub_pem, fake_session = git_client

    # 1. Verify RS256 App JWT signs and verifies with matching RSA public key.
    app_jwt = provider.create_app_jwt()
    decoded = jwt.decode(app_jwt, pub_pem, algorithms=["RS256"])
    assert decoded["iss"] == "12345"

    # 2. Installation token minting & cache reuse + minimal read-only clone token.
    t1 = provider.mint_installation_token("555")
    t2 = provider.mint_installation_token("555")
    assert t1.token == t2.token == "ghs_ephemeral_token_123"
    token_posts = [c for c in fake_session.calls if c[1].endswith("/access_tokens")]
    assert len(token_posts) == 1

    clone_tok = provider.mint_clone_token("555")
    assert clone_tok.permissions == {"contents": "read"}

    # 3. Register installation, discover repos, and import into a Project.
    org_id = client.post(
        "/api/v1/organizations",
        json={"name": "Acme Corp", "slug": "acme-corp"},
    ).json()["id"]

    inst = client.post(
        f"/api/v1/organizations/{org_id}/integrations/github/installations",
        json={"external_installation_id": "555", "account_login": "acme-corp"},
    )
    assert inst.status_code == 201
    inst_id = inst.json()["id"]

    repos_resp = client.get(
        f"/api/v1/integrations/github/installations/{inst_id}/repos"
    )
    assert repos_resp.status_code == 200
    repo = repos_resp.json()["repositories"][0]
    assert repo["full_name"] == "acme-corp/billing-service"
    assert repo["private"] is True

    imported = client.post(
        "/api/v1/projects/import",
        json={
            "organization_id": org_id,
            "installation_id": inst_id,
            "repository_full_name": repo["full_name"],
            "name": "Billing Service",
            "slug": "billing-service",
            "default_branch": repo["default_branch"],
        },
    )
    assert imported.status_code == 201
    assert imported.json()["repository_full_name"] == "acme-corp/billing-service"


def test_github_webhooks_hmac_dedup_push_fork_pr_and_installation_sync(git_client):
    client, _, _, _ = git_client
    secret = "whsec_super_secret_123"

    org_id = client.post(
        "/api/v1/organizations",
        json={"name": "WH Org", "slug": "wh-org"},
    ).json()["id"]
    inst_id = client.post(
        f"/api/v1/organizations/{org_id}/integrations/github/installations",
        json={"external_installation_id": "888", "account_login": "wh-org"},
    ).json()["id"]
    proj_id = client.post(
        "/api/v1/projects/import",
        json={
            "organization_id": org_id,
            "installation_id": inst_id,
            "repository_full_name": "wh-org/api",
            "name": "API",
            "slug": "api",
        },
    ).json()["id"]
    client.post(
        f"/api/v1/projects/{proj_id}/pipeline-configs",
        json={"raw_yaml": SAMPLE_PIPELINE},
    )

    push_body = json.dumps(
        {
            "ref": "refs/heads/main",
            "after": "deadbeef1234",
            "repository": {"full_name": "wh-org/api"},
            "pusher": {"name": "alice"},
        }
    ).encode("utf-8")

    # 1. Missing or invalid signature -> 401.
    assert (
        client.post(
            "/api/v1/webhooks/github",
            content=push_body,
            headers={"X-GitHub-Delivery": "del-bad", "X-GitHub-Event": "push"},
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/api/v1/webhooks/github",
            content=push_body,
            headers={
                "X-GitHub-Delivery": "del-bad",
                "X-GitHub-Event": "push",
                "X-Hub-Signature-256": "sha256=0000forged",
            },
        ).status_code
        == 401
    )

    # 2. Valid signed push -> 202 + triggers trusted run.
    valid_sig = compute_github_signature(push_body, secret)
    push_resp = client.post(
        "/api/v1/webhooks/github",
        content=push_body,
        headers={
            "X-GitHub-Delivery": "del-push-1",
            "X-GitHub-Event": "push",
            "X-Hub-Signature-256": valid_sig,
        },
    )
    assert push_resp.status_code == 202
    assert len(push_resp.json()["runs_triggered"]) == 1
    assert push_resp.json()["trust_level"] == "trusted"

    # 3. Replay of identical delivery ID -> 200 duplicate, 0 new runs.
    replay = client.post(
        "/api/v1/webhooks/github",
        content=push_body,
        headers={
            "X-GitHub-Delivery": "del-push-1",
            "X-GitHub-Event": "push",
            "X-Hub-Signature-256": valid_sig,
        },
    )
    assert replay.status_code == 200
    assert replay.json()["status"] == "duplicate"
    assert replay.json()["runs_triggered"] == []

    # 4. Fork PR webhook -> triggers run flagged untrusted_fork.
    fork_pr_body = json.dumps(
        {
            "action": "opened",
            "pull_request": {
                "base": {"ref": "main", "repo": {"full_name": "wh-org/api"}},
                "head": {
                    "sha": "cafebabe5678",
                    "repo": {"full_name": "external-contributor/api"},
                },
                "user": {"login": "external-contributor"},
            },
        }
    ).encode("utf-8")
    fork_resp = client.post(
        "/api/v1/webhooks/github",
        content=fork_pr_body,
        headers={
            "X-GitHub-Delivery": "del-pr-fork-1",
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": compute_github_signature(fork_pr_body, secret),
        },
    )
    assert fork_resp.status_code == 202
    assert fork_resp.json()["trust_level"] == "untrusted_fork"
    fork_run_id = fork_resp.json()["runs_triggered"][0]
    with SessionLocal() as db:
        fork_run = db.get(PipelineRun, UUID(fork_run_id))
        assert fork_run is not None
        assert fork_run.trust_level == "untrusted_fork"

    # 5. Installation suspend webhook syncs installation status.
    suspend_body = json.dumps(
        {"action": "suspend", "installation": {"id": 888}}
    ).encode("utf-8")
    sus_resp = client.post(
        "/api/v1/webhooks/github",
        content=suspend_body,
        headers={
            "X-GitHub-Delivery": "del-inst-1",
            "X-GitHub-Event": "installation",
            "X-Hub-Signature-256": compute_github_signature(suspend_body, secret),
        },
    )
    assert sus_resp.status_code == 202
    with SessionLocal() as db:
        inst_row = db.get(GitInstallation, UUID(inst_id))
        assert inst_row is not None
        assert inst_row.status == "suspended"


def test_github_check_runs_and_idempotent_pr_comments(git_client):
    _, provider, _, fake_session = git_client

    check = provider.create_or_update_check_run(
        installation_id="555",
        repo_full_name="acme-corp/billing-service",
        head_sha="abc1234",
        name="SentinelCI Release Gate",
        status="completed",
        conclusion="failure",
        title="Release gate blocked (Score 90/100)",
        summary="1 high vulnerability detected.",
        annotations=[
            CheckRunAnnotation(
                path="requirements/base.txt",
                start_line=5,
                end_line=5,
                annotation_level="failure",
                title="CVE-2021-33503",
                message="Upgrade urllib3 to 1.26.5",
            )
        ],
    )
    assert check["id"] == 9001

    sample_result = {
        "security": {
            "score": 90,
            "counts": {"critical": 0, "high": 1, "medium": 0, "low": 0},
            "gate": {"passed": False},
            "findings": [
                {
                    "id": "CVE-2021-33503",
                    "severity": "high",
                    "package": "urllib3",
                    "installed_version": "1.26.4",
                    "action": "Upgrade urllib3 to 1.26.5 or later.",
                }
            ],
        },
        "quality": {"coverage_percent": 85.0},
    }
    body = provider.build_pr_comment_body(sample_result)
    assert PR_COMMENT_MARKER in body
    assert "BLOCKED" in body

    # First call POSTs new comment; second call PATCHes existing comment (no spam).
    provider.upsert_pr_comment("555", "acme-corp/billing-service", 12, body)
    provider.upsert_pr_comment("555", "acme-corp/billing-service", 12, body + "updated")
    assert len(fake_session.comments) == 1
    assert "updated" in fake_session.comments[0]["body"]


def test_ssrf_webhook_protection_retry_backoff_and_encrypted_channels(
    git_client,
    monkeypatch,
):
    client, _, _, _ = git_client

    # 1. Anti-SSRF URL validation blocks non-HTTPS, loopback, IMDS, RFC1918, IPv6 loopback.
    blocked_urls = [
        "http://discord.com/api/webhooks/1/2",
        "https://127.0.0.1/hook",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.5/internal",
        "https://192.168.1.10/admin",
        "https://[::1]/local",
        "https://localhost/hook",
        "https://user:pass@discord.com/hook",
    ]
    for bad_url in blocked_urls:
        with pytest.raises(SSRFBlockedError):
            validate_webhook_url(bad_url)

    # DNS rebinding / private resolution blocked.
    with pytest.raises(SSRFBlockedError):
        validate_webhook_url(
            "https://rebind.evil.test/hook",
            resolver=lambda _h: ["169.254.169.254"],
        )

    # 2. Retry with exponential backoff succeeds on attempt 3 after 429 & 503.
    class _FlakyWebhookSession:
        def __init__(self, statuses: list[int]) -> None:
            self._statuses = list(statuses)
            self.calls = 0

        def post(self, _url, **_kwargs):
            code = self._statuses[self.calls]
            self.calls += 1
            return _MockResponse(code)

    sleeps: list[float] = []
    flaky = _FlakyWebhookSession([429, 503, 204])
    res = deliver_webhook(
        "https://discord.com/api/webhooks/123/abc",
        build_channel_payload(
            "slack",
            {
                "generated_at": "2026-12-24T00:00:00Z",
                "project": {"name": "SentinelCI"},
                "run": {"branch": "main", "commit": "abc1234", "actor": "dev"},
                "quality": {
                    "coverage_percent": 90,
                    "tests_status": "passed",
                    "lint_status": "passed",
                },
                "security": {
                    "status": "passed",
                    "score": 100,
                    "counts": {"critical": 0, "high": 0},
                    "findings": [],
                },
            },
        ),
        signing_secret="sig-secret",
        session=flaky,  # type: ignore[arg-type]
        sleep_fn=sleeps.append,
        resolver=lambda _h: ["162.159.135.232"],
    )
    assert res == {"delivered": True, "status_code": 204, "attempts": 3}
    assert sleeps == [0.5, 1.0]

    # 302 redirect blocked as SSRF!
    redir = _FlakyWebhookSession([302])
    with pytest.raises(SSRFBlockedError, match="redirect"):
        deliver_webhook(
            "https://discord.com/api/webhooks/123/abc",
            {"hello": "world"},
            session=redir,  # type: ignore[arg-type]
            resolver=lambda _h: ["162.159.135.232"],
        )

    # Persistent 500 exhausts retries -> NotificationDeliveryError.
    broken = _FlakyWebhookSession([500, 500, 500])
    with pytest.raises(NotificationDeliveryError):
        deliver_webhook(
            "https://discord.com/api/webhooks/123/abc",
            {"hello": "world"},
            session=broken,  # type: ignore[arg-type]
            sleep_fn=lambda _s: None,
            resolver=lambda _h: ["162.159.135.232"],
        )

    # 3. Encrypted notification channel CRUD rejects private URL & hides URL in API.
    org_id = client.post(
        "/api/v1/organizations",
        json={"name": "Notif Org", "slug": "notif-org"},
    ).json()["id"]
    proj_id = client.post(
        "/api/v1/projects",
        json={
            "organization_id": org_id,
            "name": "Notif App",
            "slug": "notif-app",
            "repository_full_name": "notif-org/notif-app",
        },
    ).json()["id"]

    ssrf_resp = client.post(
        f"/api/v1/projects/{proj_id}/notifications/channels",
        json={
            "channel_type": "webhook",
            "name": "evil",
            "webhook_url": "https://169.254.169.254/latest/meta-data/",
        },
    )
    assert ssrf_resp.status_code == 422

    monkeypatch.setattr(
        "app.api.v1.notifications.validate_webhook_url",
        lambda url: validate_webhook_url(url, resolver=lambda _h: ["162.159.135.232"]),
    )
    ok_chan = client.post(
        f"/api/v1/projects/{proj_id}/notifications/channels",
        json={
            "channel_type": "discord",
            "name": "security-alerts",
            "webhook_url": "https://discord.com/api/webhooks/999/secret-tok",
        },
    )
    assert ok_chan.status_code == 201
    assert "secret-tok" not in ok_chan.text

import base64
import json
from datetime import timedelta
from io import BytesIO
from pathlib import Path
from urllib.parse import quote
from uuid import UUID

import pytest
from fastapi.testclient import TestClient

from app.auth.security import AuthConfigurationError, create_access_token
from app.db.base import utc_now
from app.db.models import ApiToken, Project, Secret
from app.db.session import SessionLocal, init_db, reset_db_engine
from app.main import app, aws_service, rate_limiter
from app.services.secrets_service import SecretsConfigurationError, SecretsService
from worker.redactor import REDACTION_MASK, SecretRedactor


class _FakeS3:
    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}

    def put_object(self, Bucket, Key, Body, **_kwargs):
        self.objects[f"{Bucket}/{Key}"] = Body if isinstance(Body, bytes) else Body.read()
        return {"ETag": "fake"}

    def get_object(self, Bucket, Key):
        return {"Body": BytesIO(self.objects[f"{Bucket}/{Key}"])}


@pytest.fixture()
def sec_client(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "test_security.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    monkeypatch.setenv("DATABASE_URL", db_url)
    reset_db_engine(db_url)
    init_db()
    rate_limiter.reset()

    fake_s3 = _FakeS3()
    monkeypatch.setattr(aws_service, "_clients", {"s3": fake_s3})

    with TestClient(app) as client:
        yield client, fake_s3

    rate_limiter.reset()
    reset_db_engine("sqlite:///:memory:")


def _register(client: TestClient, email: str, name: str) -> dict:
    resp = client.post(
        "/api/v1/auth/register",
        json={"email": email, "display_name": name},
    )
    assert resp.status_code == 201
    return resp.json()


def test_deny_by_default_unauthenticated_requests_rejected(sec_client):
    client, _ = sec_client
    protected_calls = [
        ("GET", "/api/v1/auth/me"),
        ("GET", "/api/v1/organizations"),
        ("POST", "/api/v1/organizations"),
        ("GET", "/api/v1/projects"),
        ("POST", "/api/v1/worker/jobs/claim"),
        ("POST", "/api/v1/orchestrator/reap-leases"),
    ]
    for method, path in protected_calls:
        resp = client.request(method, path)
        assert resp.status_code == 401, f"Expected 401 for {method} {path}, got {resp.status_code}"

    # Expired JWT rejected with 401.
    reg = _register(client, "exp@acme.test", "Expired User")
    expired_jwt = create_access_token(
        user_id=UUID(reg["user"]["id"]),
        email="exp@acme.test",
        display_name="Expired User",
        expires_minutes=-5,
    )
    resp = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {expired_jwt}"},
    )
    assert resp.status_code == 401


def test_scoped_api_token_hashing_org_scoping_and_revocation(sec_client):
    client, _ = sec_client
    owner = _register(client, "tok@acme.test", "Token Owner")
    headers = {"Authorization": f"Bearer {owner['access_token']}"}

    org_a = client.post(
        "/api/v1/organizations",
        json={"name": "Org A", "slug": "org-tok-a"},
        headers=headers,
    ).json()
    org_b = client.post(
        "/api/v1/organizations",
        json={"name": "Org B", "slug": "org-tok-b"},
        headers=headers,
    ).json()

    created = client.post(
        "/api/v1/auth/tokens",
        json={
            "name": "ci-org-a-token",
            "organization_id": org_a["id"],
            "scopes": ["read", "write"],
            "expires_in_days": 7,
        },
        headers=headers,
    )
    assert created.status_code == 201
    token_data = created.json()
    plaintext = token_data["plaintext_token"]
    assert plaintext.startswith("sci_")

    # Plaintext token is NEVER stored in DB or returned by GET /auth/tokens.
    with SessionLocal() as db:
        row = db.get(ApiToken, UUID(token_data["id"]))
        assert row is not None
        assert plaintext not in row.token_hash
        assert len(row.token_hash) == 64

    listed = client.get("/api/v1/auth/tokens", headers=headers).json()
    assert "plaintext_token" not in listed[0]

    # Token works for Org A, blocked (403) on Org B.
    tok_headers = {"Authorization": f"Bearer {plaintext}"}
    org_a_resp = client.get(f"/api/v1/organizations/{org_a['id']}", headers=tok_headers)
    org_b_resp = client.get(f"/api/v1/organizations/{org_b['id']}", headers=tok_headers)
    assert org_a_resp.status_code == 200
    assert org_b_resp.status_code == 403

    # Revoking token immediately blocks further use (401).
    rev = client.delete(f"/api/v1/auth/tokens/{token_data['id']}", headers=headers)
    assert rev.status_code == 204
    revoked_resp = client.get(
        f"/api/v1/organizations/{org_a['id']}", headers=tok_headers
    )
    assert revoked_resp.status_code == 401


def test_multi_tenant_idor_and_rbac_role_matrix(sec_client):
    client, _ = sec_client
    owner_a = _register(client, "owner-a@acme.test", "Owner A")
    owner_b = _register(client, "owner-b@rival.test", "Owner B")
    viewer_a = _register(client, "viewer-a@acme.test", "Viewer A")
    dev_a = _register(client, "dev-a@acme.test", "Dev A")
    maint_a = _register(client, "maint-a@acme.test", "Maintainer A")

    h_owner_a = {"Authorization": f"Bearer {owner_a['access_token']}"}
    h_owner_b = {"Authorization": f"Bearer {owner_b['access_token']}"}
    h_viewer_a = {"Authorization": f"Bearer {viewer_a['access_token']}"}
    h_dev_a = {"Authorization": f"Bearer {dev_a['access_token']}"}
    h_maint_a = {"Authorization": f"Bearer {maint_a['access_token']}"}

    org_a = client.post(
        "/api/v1/organizations",
        json={"name": "Acme A", "slug": "acme-a"},
        headers=h_owner_a,
    ).json()
    proj_a = client.post(
        "/api/v1/projects",
        json={
            "organization_id": org_a["id"],
            "name": "Secret App",
            "slug": "secret-app",
            "repository_full_name": "acme-a/secret-app",
        },
        headers=h_owner_a,
    ).json()

    # Assign Org A roles.
    for user_reg, role in (
        (viewer_a, "viewer"),
        (dev_a, "developer"),
        (maint_a, "maintainer"),
    ):
        resp = client.post(
            f"/api/v1/organizations/{org_a['id']}/members",
            json={"user_id": user_reg["user"]["id"], "role": role},
            headers=h_owner_a,
        )
        assert resp.status_code == 201

    # Seed a failing run with 1 finding so we can test finding/waiver RBAC + IDOR.
    run_a = client.post(
        f"/api/v1/projects/{proj_a['id']}/runs",
        json={
            "branch": "main",
            "tests_status": "passed",
            "lint_status": "passed",
            "evidence_complete": True,
            "findings": [
                {
                    "advisory_id": "CVE-2026-0001",
                    "severity": "high",
                    "package_name": "urllib3",
                    "fix_available": True,
                }
            ],
        },
        headers=h_dev_a,
    ).json()
    finding_a = client.get(
        f"/api/v1/projects/{proj_a['id']}/findings", headers=h_viewer_a
    ).json()["items"][0]

    # Cross-tenant IDOR: Owner B gets 403 on EVERY Org A resource.
    for path in (
        f"/api/v1/organizations/{org_a['id']}",
        f"/api/v1/projects/{proj_a['id']}",
        f"/api/v1/runs/{run_a['id']}",
        f"/api/v1/findings/{finding_a['id']}",
        f"/api/v1/projects/{proj_a['id']}/secrets",
    ):
        assert client.get(path, headers=h_owner_b).status_code == 403
    assert client.get("/api/v1/projects", headers=h_owner_b).json()["total"] == 0

    # Role checks within Org A:
    # Viewer can read, cannot trigger runs, create waivers, or create secrets.
    viewer_proj = client.get(f"/api/v1/projects/{proj_a['id']}", headers=h_viewer_a)
    assert viewer_proj.status_code == 200
    assert (
        client.post(
            f"/api/v1/projects/{proj_a['id']}/runs",
            json={"branch": "main"},
            headers=h_viewer_a,
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/projects/{proj_a['id']}/secrets",
            json={"name": "DB_PASS", "value": "super-secret-value"},
            headers=h_viewer_a,
        ).status_code
        == 403
    )

    # Developer cannot create waivers (maintainer+) or create secrets (maintainer+).
    waiver_body = {
        "approved_by": "dev-a",
        "reason": "Testing RBAC enforcement",
        "expires_at": (utc_now() + timedelta(days=7)).isoformat(),
    }
    assert (
        client.post(
            f"/api/v1/findings/{finding_a['id']}/waivers",
            json=waiver_body,
            headers=h_dev_a,
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/projects/{proj_a['id']}/secrets",
            json={"name": "DB_PASS", "value": "super-secret-value"},
            headers=h_dev_a,
        ).status_code
        == 403
    )

    # Maintainer CAN create waivers & secrets, CANNOT delete secrets (admin+) or projects (admin+).
    assert (
        client.post(
            f"/api/v1/findings/{finding_a['id']}/waivers",
            json=waiver_body,
            headers=h_maint_a,
        ).status_code
        == 201
    )
    sec_resp = client.post(
        f"/api/v1/projects/{proj_a['id']}/secrets",
        json={"name": "DB_PASS", "value": "super-secret-value"},
        headers=h_maint_a,
    )
    assert sec_resp.status_code == 201
    secret_id = sec_resp.json()["id"]
    assert (
        client.delete(
            f"/api/v1/projects/{proj_a['id']}/secrets/{secret_id}",
            headers=h_maint_a,
        ).status_code
        == 403
    )
    assert (
        client.delete(
            f"/api/v1/projects/{proj_a['id']}/secrets/{secret_id}",
            headers=h_owner_a,
        ).status_code
        == 204
    )


def test_kms_secrets_vault_fork_isolation_and_multi_encoding_log_redaction(
    sec_client,
):
    client, _ = sec_client
    owner = _register(client, "vault@acme.test", "Vault Owner")
    headers = {
        "Authorization": f"Bearer {owner['access_token']}",
        "X-Worker-Token": "sentinelci-local-worker-token",
    }

    org = client.post(
        "/api/v1/organizations",
        json={"name": "Vault Org", "slug": "vault-org"},
        headers=headers,
    ).json()
    proj = client.post(
        "/api/v1/projects",
        json={
            "organization_id": org["id"],
            "name": "Vault App",
            "slug": "vault-app",
            "repository_full_name": "vault-org/vault-app",
        },
        headers=headers,
    ).json()

    secret_plaintext = "s3cr3t/tok+en=XYZ987!"
    create_sec = client.post(
        f"/api/v1/projects/{proj['id']}/secrets",
        json={"name": "DEPLOY_TOKEN", "value": secret_plaintext},
        headers=headers,
    )
    assert create_sec.status_code == 201
    assert secret_plaintext not in create_sec.text

    # Verify DB stores ONLY envelope ciphertext (never plaintext).
    with SessionLocal() as db:
        row = db.get(Secret, UUID(create_sec.json()["id"]))
        assert row is not None
        assert secret_plaintext not in row.encrypted_value
        envelope = json.loads(row.encrypted_value)
        assert envelope["alg"] == "AES-256-GCM-ENVELOPE"

        proj_row = db.get(Project, UUID(proj["id"]))
        svc = SecretsService()
        assert svc.resolve_runtime_secrets(db, proj_row, trust_level="trusted") == {
            "DEPLOY_TOKEN": secret_plaintext
        }
        # Untrusted fork PR MUST receive zero secrets.
        assert svc.resolve_runtime_secrets(db, proj_row, trust_level="untrusted_fork") == {}

    # Verify multi-encoding redactor + live worker log ingestion scrubber.
    b64_secret = base64.b64encode(secret_plaintext.encode("utf-8")).decode("ascii")
    url_secret = quote(secret_plaintext, safe="")
    redactor = SecretRedactor([secret_plaintext])
    scrubbed = redactor.redact(f"raw={secret_plaintext} b64={b64_secret} url={url_secret}")
    assert secret_plaintext not in scrubbed
    assert b64_secret not in scrubbed
    assert url_secret not in scrubbed
    assert scrubbed.count(REDACTION_MASK) == 3

    # Trigger a real run & stream log lines containing encoded secret variants.
    pipeline_yaml = """
version: 1
jobs:
  build:
    name: Build
    steps:
      - name: Leak Attempt
        run: env
"""
    client.post(
        f"/api/v1/projects/{proj['id']}/pipeline-configs",
        json={"raw_yaml": pipeline_yaml},
        headers=headers,
    )
    run_id = client.post(
        f"/api/v1/projects/{proj['id']}/runs/trigger",
        json={"branch": "main"},
        headers=headers,
    ).json()["id"]
    job = client.post(
        "/api/v1/worker/jobs/claim", json={"worker_id": "w-sec"}, headers=headers
    ).json()
    step_id = job["steps"][0]["id"]

    client.post(
        f"/api/v1/worker/steps/{step_id}/logs",
        json={"content": f"Leaked: {secret_plaintext} | {b64_secret} | {url_secret}\n"},
        headers=headers,
    )
    client.post(f"/api/v1/worker/steps/{step_id}/finalize", headers=headers)

    archived = client.get(
        f"/api/v1/runs/{run_id}/steps/{step_id}/logs", headers=headers
    ).json()
    assert secret_plaintext not in archived["content"]
    assert b64_secret not in archived["content"]
    assert url_secret not in archived["content"]
    assert REDACTION_MASK in archived["content"]


def test_edge_security_headers_strict_cors_rate_limit_and_prod_fail_fast(
    sec_client,
    monkeypatch,
):
    client, _ = sec_client

    # 1. Security headers present on every response.
    resp = client.get("/health")
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["x-frame-options"] == "DENY"
    assert resp.headers["referrer-policy"] == "strict-origin-when-cross-origin"
    assert "content-security-policy" in resp.headers
    assert "x-request-id" in resp.headers

    # 2. Strict CORS: allowed origin passes, untrusted origin blocked (never '*').
    ok_cors = client.options(
        "/health",
        headers={
            "Origin": "http://127.0.0.1:8080",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert ok_cors.headers.get("access-control-allow-origin") == "http://127.0.0.1:8080"

    bad_cors = client.options(
        "/health",
        headers={
            "Origin": "https://attacker.evil.example",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert bad_cors.headers.get("access-control-allow-origin") is None

    # 3. Rate limiter returns 429 + Retry-After when exceeded.
    original_max = rate_limiter.max_requests
    rate_limiter.max_requests = 2
    rate_limiter.reset()
    try:
        assert client.get("/").status_code == 200
        assert client.get("/").status_code == 200
        throttled = client.get("/")
        assert throttled.status_code == 429
        assert "retry-after" in throttled.headers
    finally:
        rate_limiter.max_requests = original_max
        rate_limiter.reset()

    # 4. Production fail-fast on missing JWT / KMS secrets.
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("SENTINELCI_JWT_SECRET", raising=False)
    monkeypatch.delenv("SENTINELCI_KMS_MASTER_KEY", raising=False)
    with pytest.raises(AuthConfigurationError):
        create_access_token(UUID("00000000-0000-0000-0000-000000000001"), "a@b.c", "A")
    with pytest.raises(SecretsConfigurationError):
        SecretsService()


def test_github_oauth_state_validation_and_callback(sec_client, monkeypatch):
    client, _ = sec_client
    monkeypatch.setenv("GITHUB_OAUTH_CLIENT_ID", "gh-client-123")
    monkeypatch.setenv("GITHUB_OAUTH_CLIENT_SECRET", "gh-secret-456")

    login = client.get("/api/v1/auth/github/login")
    assert login.status_code == 200
    state = login.json()["state"]
    assert "github.com/login/oauth/authorize" in login.json()["authorization_url"]

    # Forged state rejected.
    bad_cb = client.get("/api/v1/auth/github/callback?code=abc&state=forged")
    assert bad_cb.status_code == 401

    monkeypatch.setattr(
        "app.api.v1.auth._exchange_github_oauth_code",
        lambda _code: {
            "email": "octocat@github.test",
            "display_name": "Octocat",
            "external_subject": "github:42",
        },
    )
    ok_cb = client.get(f"/api/v1/auth/github/callback?code=valid&state={state}")
    assert ok_cb.status_code == 200
    assert ok_cb.json()["user"]["email"] == "octocat@github.test"

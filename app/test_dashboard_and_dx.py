"""Milestone 7 verification tests: live dashboard CSP/a11y/ID contracts and cross-platform DX."""

from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app

REPO_ROOT = Path(__file__).resolve().parent.parent
DASHBOARD_DIR = REPO_ROOT / "app" / "dashboard"


def test_dashboard_routes_and_security_headers() -> None:
    client = TestClient(app)

    for path in (
        "/dashboard",
        "/dashboard-assets/app.js",
        "/dashboard-assets/styles.css",
        "/dashboard-assets/font.css",
    ):
        resp = client.get(path)
        assert resp.status_code == 200, f"Unexpected status for {path}: {resp.status_code}"
        csp = resp.headers.get("content-security-policy", "")
        assert "default-src 'self'" in csp
        assert "script-src 'self'" in csp
        assert resp.headers.get("x-frame-options") == "DENY"
        assert resp.headers.get("x-content-type-options") == "nosniff"


def test_dashboard_html_is_csp_safe_and_accessible() -> None:
    html = (DASHBOARD_DIR / "index.html").read_text(encoding="utf-8")

    # Zero inline script blocks (all <script> tags must reference external src)
    script_tags = re.findall(r"<script\b([^>]*)>", html, flags=re.IGNORECASE)
    assert len(script_tags) == 1
    assert 'src="/dashboard-assets/app.js"' in script_tags[0]

    # Zero inline event handlers or inline style attributes
    assert not re.search(r"\bon[a-z]+\s*=", html, flags=re.IGNORECASE)
    assert not re.search(r"\bstyle\s*=", html, flags=re.IGNORECASE)

    # Required WCAG landmarks, skip link, mobile drawer, modals, and views
    for required in (
        'class="skip-link"',
        "<main ",
        "<nav ",
        "<header ",
        "<footer ",
        'id="mobile-menu-toggle"',
        'aria-expanded="false"',
        'aria-controls="sidebar-nav"',
        'id="auth-dialog"',
        'id="org-dialog"',
        'id="project-dialog"',
        'id="waiver-dialog"',
        'id="view-overview"',
        'id="header-auth-btn"',
        'id="clerk-signin-btn"',
        'id="view-walkthrough"',
        'id="explainer-canvas"',
        'id="explainer-recorded-video"',
        'id="auth-api-base-input"',
        'id="view-pipelines"',
        'id="view-findings"',
        'id="view-artifacts"',
        'id="view-settings"',
    ):
        assert required in html, f"Missing expected accessibility/UI marker: {required}"


def test_dashboard_css_enforces_readable_typography_and_responsive_rules() -> None:
    css = (DASHBOARD_DIR / "styles.css").read_text(encoding="utf-8")

    font_sizes = [
        float(m)
        for m in re.findall(r"font-size\s*:\s*([0-9]+(?:\.[0-9]+)?)px", css)
    ]
    assert font_sizes, "Expected explicit px font-size declarations"
    assert min(font_sizes) >= 12.0, f"Found micro-font below 12px: {min(font_sizes)}px"

    assert ":focus-visible" in css
    assert "@media (prefers-reduced-motion: reduce)" in css
    assert "@media (max-width: 760px)" in css


def test_dashboard_js_matches_html_ids_and_api_v1_contract() -> None:
    html = (DASHBOARD_DIR / "index.html").read_text(encoding="utf-8")
    js = (DASHBOARD_DIR / "app.js").read_text(encoding="utf-8")

    # Zero hardcoded demo repository slugs or inline HTML event handlers
    assert "NR0498/sentinelci" not in js
    assert not re.search(
        r"\b(onclick|onchange|onsubmit|onerror|onload|oninput|onmouseover|onfocus)\s*=",
        js,
        flags=re.IGNORECASE,
    )
    assert 'style="' not in js

    # Every static $("some-id") lookup in app.js must exist as id="some-id" in index.html
    html_ids = set(re.findall(r'\bid="([^"]+)"', html))
    js_ids = set(re.findall(r'\$\("([^"]+)"\)', js))
    missing_ids = sorted(js_ids - html_ids)
    assert not missing_ids, f"app.js references missing HTML IDs: {missing_ids}"

    # Verify live API v1 endpoints are wired
    for endpoint in (
        "/api/v1/auth/me",
        "/api/v1/auth/register",
        "/api/v1/auth/logout",
        "/api/v1/auth/tokens",
        "/api/v1/organizations",
        "/api/v1/projects",
        "/runs/trigger",
        "/pipeline-configs",
        "/trends",
        "/findings",
        "/waivers",
        "/artifacts",
        "/policy",
        "/secrets",
        "/environments",
        "/notifications/channels",
        "/logs/stream",
    ):
        assert endpoint in js, f"Missing API v1 endpoint wiring in app.js: {endpoint}"

    # Validate JavaScript syntax via Node when available
    node = shutil.which("node")
    if node:
        proc = subprocess.run(
            [node, "--check", str(DASHBOARD_DIR / "app.js")],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"node --check failed: {proc.stderr}"


def test_cross_platform_dx_files_and_security_policy() -> None:
    for rel_path in (
        "Makefile",
        "scripts/dev.py",
        ".env.example",
        "SECURITY.md",
        "README.md",
    ):
        assert (REPO_ROOT / rel_path).is_file(), f"Missing DX file: {rel_path}"

    env_example = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")
    for required_var in (
        "APP_ENV=",
        "ALLOWED_ORIGINS=",
        "DATABASE_URL=",
        "SENTINELCI_JWT_SECRET=",
        "SENTINELCI_KMS_MASTER_KEY=",
        "SENTINELCI_WORKER_TOKEN=",
        "S3_BUCKET=",
    ):
        assert required_var in env_example

    # Ensure no accidental real secrets in .env.example
    for forbidden in ("ghp_", "AKIA", "BEGIN RSA PRIVATE KEY", "BEGIN PRIVATE KEY"):
        assert forbidden not in env_example

    # Verify scripts/dev.py CLI parser works across platforms
    spec = importlib.util.spec_from_file_location("dev_cli", REPO_ROOT / "scripts" / "dev.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    parser = mod.build_parser()
    for subcmd in ("lint", "test", "js-check", "check", "migrate", "run", "worker"):
        parsed = parser.parse_args([subcmd])
        assert parsed.command == subcmd


def test_option_b_local_storage_and_demo_seeder(tmp_path, monkeypatch) -> None:
    """Verify Option B local storage backend and idempotent demo workspace seeding."""
    monkeypatch.setenv("STORAGE_BACKEND", "local")
    monkeypatch.setenv("LOCAL_STORAGE_DIR", str(tmp_path / "artifacts"))

    from app.services.storage_service import AwsServiceError, StorageService

    storage = StorageService()
    assert storage.backend == "local"
    assert storage.status()["connected"] is True

    from io import BytesIO

    uploaded = storage.upload(
        file_object=BytesIO(b'{"ok": true}'),
        filename="sample.json",
        content_type="application/json",
    )
    assert uploaded["s3_uri"].startswith("local://")
    assert storage.read_local_object(uploaded["key"]) == b'{"ok": true}'

    # Path traversal protection
    try:
        storage.read_local_object("../escape.txt")
        assert False, "Expected AwsServiceError for path traversal"
    except AwsServiceError:
        pass

    # Verify idempotent demo seeder works cleanly against an isolated SQLite DB
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from app.db.base import Base
    from app.db.models import Organization, Project, SecurityFinding
    from scripts.seed_demo import seed_demo_workspace

    engine = create_engine(f"sqlite:///{tmp_path / 'seed.db'}")
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine)

    with SessionLocal() as db:
        first = seed_demo_workspace(db)
        assert first["seeded"] is True
        second = seed_demo_workspace(db)
        assert second["seeded"] is False
        assert db.query(Organization).count() == 1
        assert db.query(Project).count() == 2
        assert db.query(SecurityFinding).count() == 6

    engine.dispose()

    # Verify PaaS deployment manifests exist
    for deploy_file in ("render.yaml", "railway.toml", "fly.toml", "vercel.json"):
        assert (REPO_ROOT / deploy_file).is_file(), f"Missing Option B deploy config: {deploy_file}"


def test_clerk_and_supabase_configuration_helpers(monkeypatch) -> None:
    """Verify Clerk key derivation, /api/v1/auth/config, and Supabase URL normalization."""
    import base64

    from app.auth.clerk import derive_clerk_frontend_api, get_clerk_config
    from app.db.session import detect_database_provider, resolve_database_url

    encoded = base64.b64encode(b"demo-app-42.clerk.accounts.dev$").decode("ascii").rstrip("=")
    pk = f"pk_test_{encoded}"
    assert derive_clerk_frontend_api(pk) == "demo-app-42.clerk.accounts.dev"

    monkeypatch.setenv("CLERK_PUBLISHABLE_KEY", pk)
    cfg = get_clerk_config()
    assert cfg["enabled"] is True
    assert cfg["issuer"] == "https://demo-app-42.clerk.accounts.dev"
    assert cfg["jwks_url"] == "https://demo-app-42.clerk.accounts.dev/.well-known/jwks.json"

    monkeypatch.setenv(
        "POSTGRES_URL",
        "postgres://postgres.abc:pass@aws-0-us-east-1.pooler.supabase.com:6543/"
        "postgres?supa=base-pooler.x",
    )
    monkeypatch.delenv("DATABASE_URL", raising=False)
    resolved = resolve_database_url()
    assert resolved.startswith("postgresql+psycopg://")
    assert "sslmode=require" in resolved
    assert "supa=" not in resolved
    assert detect_database_provider() == "supabase"

    client = TestClient(app)
    resp = client.get("/api/v1/auth/config")
    assert resp.status_code == 200
    body = resp.json()
    assert body["clerk_enabled"] is True
    assert body["clerk_frontend_api"] == "demo-app-42.clerk.accounts.dev"
    assert body["database_provider"] == "supabase"

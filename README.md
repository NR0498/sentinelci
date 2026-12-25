# SentinelCI

[![CI Pipeline](https://github.com/NR0498/sentinelci/actions/workflows/ci.yml/badge.svg)](https://github.com/NR0498/sentinelci/actions/workflows/ci.yml)

**Evidence-first, fail-closed CI/CD and DevSecOps control plane.** SentinelCI combines DAG-based pipeline orchestration, pull-only sandboxed job execution, 5-layer security scanning, write-only envelope-encrypted secrets, and a zero-build web console into a single self-hostable platform.

> **Live Deployments:**
> - **Full-Stack Control Plane + Console (Vercel Free Tier):** `https://sentinelci-control-plane.vercel.app/dashboard`
> - **Static Interactive Showcase:** `https://dashboard-sooty-six-33.vercel.app`

---

## Walkthrough Video

Watch the 5-chapter animated architecture walkthrough covering HMAC-verified GitHub webhooks, PostgreSQL DAG scheduling, pull-only gVisor sandboxing with log redaction, 5-layer DevSecOps scanning + CycloneDX 1.5 SBOMs, fail-closed release gates, and atomic rollouts:

<video src="docs/assets/sentinelci-walkthrough.webm" controls muted playsinline width="100%"></video>

*Direct video file:* [docs/assets/sentinelci-walkthrough.webm](docs/assets/sentinelci-walkthrough.webm) *(recorded directly from the in-app **How It Works** theater, which also exports `.webm` clips on demand in the browser).*

---

## Key Features & Visual Tour

### 1. Security & Delivery Overview
Track release-gate posture (`0–100` deterministic score), latest pipeline status, measured code coverage (`coverage.xml`), open vulnerability counts across all severities, and chronological score/coverage trends in one multi-project workspace. Supports **Clerk SSO** (`Sign in (Clerk)`) alongside email/JWT and scoped `sci_` API tokens, connected to **Supabase PostgreSQL** or standard PostgreSQL.

![SentinelCI Security and Delivery Overview](docs/assets/overview-passing.png)

### 2. Interactive System Walkthrough & Video Export
Built-in 5-chapter interactive animation theater (`#view-walkthrough`) with Play/Pause, Replay, timeline scrubbing, `1.0x / 1.5x` speed toggle, chapter jumping, `prefers-reduced-motion` support, and one-click client-side `.webm` video recording (`MediaRecorder`).

![SentinelCI Interactive System Walkthrough](docs/assets/walkthrough-video.png)

### 3. Versioned `.sentinelci.yml` DAG Pipelines & Redacted Logs
Validate and version pipeline YAML specs with Pydantic v2 and Kahn's topological sort (cycle detection), dispatch runs with trust-level isolation (`trusted` vs. `untrusted_fork`), inspect dependency-ordered DAG stages, approve protected environments, and stream redacted step logs via Server-Sent Events (SSE).

![SentinelCI Pipelines, DAG Jobs, and Logs](docs/assets/pipelines-dag-logs.png)

### 4. 5-Layer Vulnerability Triage & Time-Bound Waivers
Normalize and deduplicate findings across **SAST** (Semgrep SARIF), **SCA** (Trivy / pip-audit), **Container OS** (Trivy), **Secrets** (Gitleaks, zero-tolerance), and **IaC** (Trivy config). Non-secret findings support audited, expiring waivers while exposed secrets always fail the release gate.

![SentinelCI Findings and Time-Bound Waivers](docs/assets/findings-waivers.png)

### 5. Verifiable Artifacts, Evidence & SBOMs
Upload and analyze Trivy JSON, SentinelCI JSON, or text security reports with bounded streaming reads, automatic SHA-256 checksum verification, pass/fail gate scoring, CycloneDX 1.5 SBOM + ECDSA P-256 provenance attestation support, and S3 presigned or RBAC-protected local artifact downloads.

![SentinelCI Artifacts and Evidence](docs/assets/artifacts-evidence.png)

### 6. Project Security Policies, Write-Only Secrets Vault & Controls
Configure per-project fail-closed thresholds (`max_critical`, `max_high`, `min_coverage_percent`, unknown/unfixed toggles), store **AES-256-GCM envelope-encrypted** write-only secrets (plaintext is never returned to the browser), protect deployment environments by branch glob with manual maintainer approval gates, configure SSRF-protected Discord/Slack webhooks, and mint/revoke scoped `sci_` API tokens.

![SentinelCI Project Settings and Security Controls](docs/assets/settings-security.png)

---

## Problem & Solution

| Challenge in Conventional CI/CD | How SentinelCI Addresses It |
|---|---|
| Security scanners are advisory and easy to bypass when builds break. | **Fail-closed release gate** (`sentinelci_core/gate.py`): missing scanner evidence, exposed secrets, or policy violations block deployment by default. |
| Secrets leak into CI logs or untrusted fork pull requests. | **Write-only AES-256-GCM secrets vault**, strict untrusted-fork secret blocking, and multi-encoding streaming log redaction (`worker/redactor.py`). |
| Build runners expose inbound network surfaces and run privileged containers. | **Pull-only stateless worker agent** (`worker/agent.py`) with zero inbound ports, hardened container sandbox policies (`gVisor` / `runsc`, `--cap-drop=ALL`, `--read-only`, `--network=none`), and rootless builds. |
| Fragmented scan outputs across tools make triage noisy. | **Unified 5-category normalizer** (`sentinelci_core/normalizer.py`) with deterministic SHA-256 fingerprints, secret scrubbing, and audited expiring waivers. |

---

## Architecture & Workflow

```mermaid
flowchart LR
    GitHub["GitHub Push / PR\n(HMAC-SHA256 Webhook)"] --> API["FastAPI Control Plane\n(/api/v1/* + RBAC + Clerk/JWT)"]
    UI["Zero-Build Console\n(HTML/CSS/JS + Strict CSP)"] --> API
    API --> DB["Supabase / PostgreSQL\n(SQLAlchemy 2.0 + Alembic)"]
    API --> Storage["Object Storage\n(AWS S3 / LocalStack / Local Disk)"]
    Worker["Pull-Only Sandboxed Worker\n(gVisor runsc + Secret Redactor)"] -->|Outbound Lease Poll & Heartbeat| API
    Worker --> Scanners["5-Layer Scanners & SBOM\n(Semgrep, Trivy, Gitleaks, CycloneDX)"]
    Scanners -->|Normalized Evidence| API
    API -->|Fail-Closed Gate & Check Runs| GitHub
```

### Core Execution Flow
1. **Trigger:** A signed GitHub webhook (verified via HMAC-SHA256 with replay deduplication) or manual console trigger creates a `PipelineRun` and schedules dependency-ordered `PipelineJob` rows.
2. **Lease & Isolate:** Pull-only workers poll `POST /api/v1/orchestrator/workers/lease`, execute job steps inside hardened containers, and scrub secret values before chunked log upload.
3. **Inspect & Gate:** Normalized findings from SAST, SCA, Container, Secrets, and IaC scans plus `coverage.xml` are evaluated against `SecurityPolicy` and active `FindingWaiver` records.
4. **Approve & Deploy:** Protected environments (`production`) enforce branch patterns and maintainer/admin approval before deployment proceeds.

For deeper design details, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/SECURITY_THREAT_MODEL.md](docs/SECURITY_THREAT_MODEL.md).

---

## Technology Stack

| Layer | Technologies |
|---|---|
| **Backend & API** | Python 3.10+, FastAPI `0.135.3`, Starlette `1.3.1`, Uvicorn `0.34.2`, Pydantic v2, HTTPX / Requests |
| **Database & Migrations** | SQLAlchemy `2.0.59`, Alembic `1.20.1`, `psycopg[binary] 3.3.11` (Supabase PostgreSQL PgBouncer-ready, standard PostgreSQL, SQLite for local dev) |
| **Auth & Cryptography** | Clerk RS256 JWKS verification + `@clerk/clerk-js`, PyJWT `2.15.1`, `cryptography 46.0.7` (AES-256-GCM envelope encryption, ECDSA P-256 attestation) |
| **Storage & Events** | `boto3 1.40.76` (AWS S3 / SNS / SQS or LocalStack) with optional `STORAGE_BACKEND=local` fallback |
| **Frontend Console** | Zero-build semantic HTML5, CSS3 custom properties, self-hosted Figtree variable font (`app/dashboard/font.css`), Vanilla JS, SVG charts, HTML5 Canvas + `MediaRecorder` |
| **Execution & DevSecOps** | Pull-only worker agent, gVisor/Docker sandbox policy builder, Semgrep / Trivy / Gitleaks drivers, CycloneDX 1.5 SBOM generator |
| **Observability & Infra** | Structured JSON logging, W3C `traceparent` headers, Prometheus `/metrics`, Docker, Docker Compose, Vercel Fluid Compute (`vercel.json`), Kubernetes Helm chart, Terraform AWS modules |

---

## Prerequisites & Installation

### Prerequisites
- **Python 3.10+** (tested on Python 3.10 / 3.11)
- **Node.js 18+** (optional, used by `scripts/dev.py js-check` to validate `app/dashboard/app.js`)
- **Docker & Docker Compose** (optional, for the full PostgreSQL + LocalStack + Nginx stack)

### Local Setup (Windows / Linux / macOS)

```bash
git clone https://github.com/NR0498/sentinelci.git
cd sentinelci

python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate

python -m pip install -r requirements/dev.txt
```

Copy `.env.example` to `.env` (`Copy-Item .env.example .env` on PowerShell or `cp .env.example .env` on Linux/macOS) and adjust values as needed.

---

## Usage

### 1. Run Locally with Auto-Seeded Demo Data (Zero AWS / Docker Required)

**Windows PowerShell:**
```powershell
$env:APP_ENV = "local"
$env:DATABASE_URL = "sqlite:///./sentinelci-local.db"
$env:STORAGE_BACKEND = "local"
$env:LOCAL_STORAGE_DIR = "./.local-artifacts"
$env:SENTINELCI_AUTO_SEED_DEMO = "true"
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

**Linux / macOS:**
```bash
APP_ENV=local \
DATABASE_URL=sqlite:///./sentinelci-local.db \
STORAGE_BACKEND=local \
LOCAL_STORAGE_DIR=./.local-artifacts \
SENTINELCI_AUTO_SEED_DEMO=true \
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Open:
- **Console:** `http://127.0.0.1:8000/dashboard` (click **Sign in** -> `demo@sentinelci.dev` to explore the seeded passing and blocked projects)
- **OpenAPI Docs:** `http://127.0.0.1:8000/docs`
- **Health / Readiness / Auth Config:** `/healthz`, `/readyz`, `/api/v1/auth/config`

### 2. Full Local Stack (PostgreSQL + LocalStack S3/SNS/SQS + FastAPI + Nginx)

```bash
docker compose -f docker-compose.demo.yml up -d --build
python scripts/verify_localstack.py
# Console via Nginx proxy: http://127.0.0.1:8080/dashboard
docker compose -f docker-compose.demo.yml down
```

### 3. Start a Pull-Only Worker Agent

```bash
python scripts/dev.py worker
```

### 4. Free Cloud Deployment (Vercel + Supabase + Clerk)

SentinelCI ships with root [vercel.json](vercel.json) (`"framework": "fastapi"`, `"fluid": true`) and supports **Supabase PostgreSQL** (`POSTGRES_URL` / `SUPABASE_DB_URL` / `DATABASE_URL` with PgBouncer Transaction Pooler compatibility) plus **Clerk SSO** (`CLERK_PUBLISHABLE_KEY`, `CLERK_SECRET_KEY`). Complete setup steps for Vercel, Render (manual free Web Service), Hugging Face Spaces, and Koyeb are documented in [docs/TESTING_AND_DEPLOY_GUIDE.md](docs/TESTING_AND_DEPLOY_GUIDE.md).

---

## Project Directory Structure

```text
sentinelci/
|-- app/                        # FastAPI control plane, auth/RBAC, API v1, services, dashboard
|   |-- api/v1/                 # Versioned REST & SSE routers (auth, orgs, projects, runs, findings, artifacts, webhooks, logs)
|   |-- auth/                   # Clerk RS256 JWKS verifier, JWT/API token auth, RBAC, rate limiter
|   |-- dashboard/              # Zero-build CSP-hardened HTML/CSS/JS console + Figtree font + Canvas walkthrough
|   |-- db/                     # SQLAlchemy 2.0 ORM models, UUIDv7 PKs, Supabase/Postgres/SQLite session factory
|   |-- integrations/git/       # GitHub App RS256 client, Check Runs, idempotent PR comments
|   |-- observability/          # Structured JSON logging, W3C traceparent, Prometheus metrics, circuit breakers
|   |-- orchestrator/           # DAG job scheduler, state machine, expired-lease reaper
|   |-- schemas/                # Pydantic v2 domain & orchestrator schemas
|   `-- services/               # S3/local storage, secrets vault (AES-256-GCM), logs, cache, webhooks, notifications
|-- sentinelci_core/            # Shared pure-Python YAML DAG parser, 5-layer normalizer, scoring, fail-closed gate
|-- worker/                     # Pull-only worker agent, secret log redactor, scanner drivers, CycloneDX SBOM, sandbox policy
|-- alembic/                    # Database schema migrations
|-- demo/                       # Sample Trivy JSON files (trivy-safe.json, trivy-vulnerable.json) for gate testing
|-- deploy/                     # Unprivileged Nginx reverse proxy config (deploy/nginx/default.conf)
|-- docs/                       # Architecture, STRIDE threat model, runbooks, deploy/testing guide, README media assets
|-- infra/                      # Kubernetes Helm chart, NetworkPolicies, seccomp profile, Squid egress, AWS Terraform modules
|-- requirements/               # base.txt (prod), dev.txt (lint/test), vulnerable.txt (intentional fail-gate fixture)
|-- schemas/                    # JSON Schema for .sentinelci.yml (v1)
|-- scripts/                    # dev.py CLI helper, seed_demo.py, verify_localstack.py, backup_db.py, smoke_deploy.py
|-- tests/                      # Unit, integration, security validation, load/concurrency, Playwright & k6 harnesses
|-- Dockerfile                  # Multi-stage non-root control plane image (binds to ${PORT:-8000})
|-- Dockerfile.worker           # Non-root pull-only worker image
|-- Dockerfile.proxy            # Unprivileged Nginx reverse proxy (:8080)
|-- docker-compose.demo.yml     # Local PostgreSQL + LocalStack + API + Proxy compose stack
|-- vercel.json                 # Vercel Fluid Compute native FastAPI deployment config
|-- Makefile                    # Common developer targets (lint, test, check, run, worker)
`-- SECURITY.md                 # Vulnerability disclosure policy and security controls overview
```

---

## Testing & Validation

Run the full quality gate (Flake8 lint, dashboard JavaScript syntax check, and `pytest` with an `>=85%` coverage threshold):

```bash
python scripts/dev.py check
```

Individual commands:

```bash
python scripts/dev.py lint       # flake8 across backend, core, worker, alembic, tests, scripts
python scripts/dev.py js-check   # node --check app/dashboard/app.js
python scripts/dev.py test       # pytest with --cov-fail-under=85
```

Or via `Makefile` on Linux/macOS (`make check`, `make lint`, `make test`, `make migrate`, `make run`).

### Test Suites Included
- **Unit & API Suites (`app/test_*.py`, `tests/unit/`):** Core YAML DAG parser, 5-layer scanner normalization, scoring/gate engine, auth/Clerk/Supabase config helpers, secrets vault, storage service, dashboard CSP/accessibility/ID contracts.
- **Integration Suites (`tests/integration/`):** Full user journey (auth -> org -> project -> pipeline -> run -> findings -> waiver -> artifact) and release/ops readiness.
- **Security Validation Suite (`tests/security/test_security_validation.py`):** Cross-tenant IDOR/BOLA isolation, JWT tampering, webhook signature/replay attacks, SSRF rejection, secret redaction, and path traversal checks.
- **Concurrency & Load (`tests/load/`):** Concurrent run/API tests (`pytest`) plus optional k6 load script (`tests/load/k6_control_plane.js`) and Playwright browser E2E suite (`tests/e2e/dashboard.spec.js`).

---

## Results, Demonstrations & Implementation Status

### Verified Local & Cloud Results
- **Automated Test Suite:** `83/83` tests passing (`88.29%` coverage, `0` Flake8 errors, `0` JS syntax errors).
- **Sample Gate Fixtures:** Upload [demo/trivy-safe.json](demo/trivy-safe.json) (`PASS`, score `100`) or [demo/trivy-vulnerable.json](demo/trivy-vulnerable.json) (`FAIL`, policy gate blocked) in **Artifacts & Evidence** to verify live analysis.
- **Live Vercel Control Plane Verification:** `/healthz`, `/readyz`, `/api/v1/auth/config`, `/dashboard`, `POST /api/v1/auth/register` (`demo@sentinelci.dev`), seeded projects, 5-category findings, and live `trivy-vulnerable.json` upload verified on `https://sentinelci-control-plane.vercel.app`.

### Implementation Maturity

| Capability | Status | Notes |
|---|---|---|
| Control Plane REST/SSE API, RBAC, Multi-Tenancy, Audit Logs | **Implemented & Verified** | Covered by 83 unit, integration, security, and load tests. |
| 5-Layer Normalizer, Fail-Closed Gate, Time-Bound Waivers | **Implemented & Verified** | SAST, SCA, Container, Secrets (zero-tolerance), IaC, CycloneDX 1.5 SBOM. |
| Write-Only AES-256-GCM Secrets Vault & Streaming Log Redactor | **Implemented & Verified** | Envelope-encrypted at rest; plaintext never returned to clients. |
| Zero-Build Dashboard + Canvas Walkthrough Video Player | **Implemented & Verified** | Strict CSP, WCAG 2.1 AA landmarks, `.webm` client-side export. |
| Clerk SSO (RS256 JWKS) & Supabase PostgreSQL Support | **Implemented (Env-Activated)** | Activates automatically when `CLERK_PUBLISHABLE_KEY` / `POSTGRES_URL` are configured; falls back cleanly to local email auth / SQLite when omitted. |
| GitHub App Check Runs, Webhooks, Discord/Slack Notifications | **Implemented (Requires Provider Credentials)** | Tested with mocks/HMAC fixtures; requires real GitHub App / webhook URLs in production. |
| Hardened gVisor/Kubernetes Worker Cluster & AWS Terraform | **Implemented (Infra Provisioning Required)** | Sandbox policy builder, Helm chart, NetworkPolicies, and Terraform modules are tested statically; live AWS/gVisor cluster provisioning is environment-dependent. |
| GitLab / Bitbucket Native Webhook Adapters & Supabase Storage Bucket Backend | **Planned** | Extensible via `app/integrations/git/` and `app/services/storage_service.py`. |

---

## Documentation, Author & Acknowledgements

- **Additional Docs:** [Architecture](docs/ARCHITECTURE.md) | [STRIDE Threat Model](docs/SECURITY_THREAT_MODEL.md) | [Operational Runbooks](docs/RUNBOOKS.md) | [Self-Testing & Free Deploy Guide](docs/TESTING_AND_DEPLOY_GUIDE.md) | [Security Policy](SECURITY.md)
- **Repository Maintainer:** [NR0498](https://github.com/NR0498/sentinelci)
- **License:** No root `LICENSE` file is currently committed in this repository. The bundled **Figtree** typeface (`app/dashboard/font.css`) is licensed under the SIL Open Font License 1.1 ([app/dashboard/OFL.txt](app/dashboard/OFL.txt)).
- **Acknowledgements:** Built with [FastAPI](https://fastapi.tiangolo.com/), [SQLAlchemy](https://www.sqlalchemy.org/), [Supabase](https://supabase.com/), [Clerk](https://clerk.com/), [Trivy](https://trivy.dev/), [Semgrep](https://semgrep.dev/), [Gitleaks](https://github.com/gitleaks/gitleaks), and [gVisor](https://gvisor.dev/).

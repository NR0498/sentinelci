# SentinelCI

[![CI Pipeline](https://github.com/NR0498/sentinelci/actions/workflows/ci.yml/badge.svg)](https://github.com/NR0498/sentinelci/actions/workflows/ci.yml)

SentinelCI is an evidence-first CI/CD and DevSecOps control plane built with
FastAPI, SQLAlchemy 2.0 + Alembic (PostgreSQL), S3/SNS/SQS artifact & log
storage, pull-only sandboxed workers, and a responsive multi-project security
console.

## Core Capabilities

- **Multi-tenant Control Plane (`/api/v1/*`):** Organizations, projects,
  versioned `.sentinelci.yml` pipeline configs, DAG runs/jobs/steps, findings,
  time-bound revocable waivers, indexed artifacts, environments, and audit logs.
- **Fail-Closed DevSecOps Engine (`sentinelci_core/`):** Unified normalization
  and release-gate scoring across **SAST** (Semgrep SARIF), **SCA** (pip-audit /
  Trivy), **Container** (Trivy), **Secrets** (Gitleaks, zero-tolerance), and
  **IaC** (Trivy config), plus CycloneDX 1.5 SBOM & ECDSA P-256 attestation
  generation (`worker/scanners/sbom.py`).
- **DAG Orchestrator (`app/orchestrator/`):** Dependency-ordered job scheduling,
  branch-protected deployment environments with maintainer approval gates, lease
  heartbeats & expired-lease reaping, fork-isolated SHA-256 caching, and chunked
  step log ingestion with S3 gzip archival and SSE streaming.
- **GitHub & Notification Integrations (`app/integrations/`, `app/services/`):**
  GitHub App RS256 installation tokens, Check Runs, idempotent PR comment
  upserts, HMAC-SHA256 signed & deduplicated webhook ingress, and SSRF-protected
  HTTPS-only Discord/Slack/signed webhook delivery.
- **Sandboxed Pull-Only Execution (`worker/`):** Pull-only worker agent with
  graceful `SIGTERM` drain, multi-encoding secret log scrubber, container
  sandboxing (gVisor/Kata/seccomp/cgroups), rootless Kaniko builds, and
  Kubernetes NetworkPolicies + Helm chart + Terraform AWS modules (`infra/`).
- **Accessible Multi-Project Console (`app/dashboard/`):** Live `/api/v1/*`
  dashboard with Overview KPIs & DB trend charts, Pipelines & DAG/SSE Logs,
  Findings & Waiver Triage, Artifacts upload/download, and Project Settings
  (policy, write-only secrets vault, environments, webhooks, scoped API tokens).
  Enforces strict CSP (zero inline scripts/handlers) and falls back cleanly to a
  labeled read-only demo snapshot when hosted statically without a backend API.

## Architecture & Engineering Documentation

- [Project Audit](docs/PROJECT_AUDIT.md)
- [System Architecture](docs/ARCHITECTURE.md)
- [Security Threat Model (STRIDE)](docs/SECURITY_THREAT_MODEL.md)
- [Production Gap Analysis](docs/PRODUCTION_GAP_ANALYSIS.md)
- [Development Roadmap](docs/DEVELOPMENT_ROADMAP.md)
- [Production Readiness Checklist](docs/PRODUCTION_CHECKLIST.md)
- [Operational Runbooks](docs/RUNBOOKS.md)
- [Security Disclosure Policy](SECURITY.md)

## Quick Start (Cross-Platform: Windows / Linux / macOS)

### 1. Local Python Development

Create a virtual environment, install dev dependencies, copy `.env.example`, and
run checks using the cross-platform `scripts/dev.py` helper (or `make` on
Linux/macOS):

```bash
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# Linux / macOS:      source .venv/bin/activate

python -m pip install -r requirements/dev.txt
cp .env.example .env

# Run linter, dashboard JS syntax check, and full pytest suite
python scripts/dev.py check

# Start the FastAPI control plane locally
python scripts/dev.py run --reload
```

Open:

- Console: `http://127.0.0.1:8000/dashboard`
- OpenAPI docs: `http://127.0.0.1:8000/docs`
- Liveness / Readiness: `http://127.0.0.1:8000/healthz` and `http://127.0.0.1:8000/readyz`

### 2. Full Local Stack (PostgreSQL + LocalStack S3/SNS/SQS + FastAPI + Unprivileged Nginx)

```bash
docker compose -f docker-compose.demo.yml up -d --build
```

Open:

- Console via Nginx (`:8080`): `http://127.0.0.1:8080/dashboard`
- API docs: `http://127.0.0.1:8080/docs`

Verify LocalStack S3 + SNS + SQS end-to-end:

```bash
python scripts/verify_localstack.py
```

Stop the stack:

```bash
docker compose -f docker-compose.demo.yml down
```

### 3. Running a Pull-Only Worker

Configure `SENTINELCI_API_URL` and `SENTINELCI_WORKER_TOKEN` (or mTLS cert/key)
in `.env`, then run:

```bash
python scripts/dev.py worker
```

## Repository Structure

```text
sentinelci/
|-- app/                        # FastAPI control plane, auth/RBAC, API v1, services, dashboard
|   |-- api/v1/                 # Versioned REST & SSE routers
|   |-- auth/                   # JWT, scoped API tokens, RBAC, rate limiter
|   |-- dashboard/              # Accessible CSP-hardened HTML/CSS/JS console
|   |-- db/                     # SQLAlchemy 2.0 models, UUIDv7 PKs, RLS policies
|   |-- integrations/git/       # GitHub App RS256 provider, Check Runs, PR comments
|   |-- orchestrator/           # DAG scheduler, state machine, lease reaper
|   |-- schemas/                # Pydantic v2 domain & orchestrator schemas
|   `-- services/               # Storage (S3/SNS/SQS), logs, cache, secrets, webhooks, notifications
|-- sentinelci_core/            # Shared fail-closed scoring, 5-category normalizer, gate, YAML parser
|-- worker/                     # Pull-only worker agent, log redactor, scanners, SBOM, sandbox drivers
|-- alembic/                    # PostgreSQL/SQLite schema migrations
|-- infra/                      # Helm chart, AWS Terraform modules, K8s NetworkPolicies, seccomp, Squid egress
|-- requirements/               # Consolidated base.txt, dev.txt, vulnerable.txt
|-- schemas/                    # JSON Schema for .sentinelci.yml (v1)
|-- scripts/                    # Cross-platform dev.py, LocalStack verifier, pipeline result & notify helpers
|-- tests/                      # Unit, E2E journey, security validation, Playwright E2E, k6 load, scanner benchmarks
|-- docs/                       # Audit, architecture, STRIDE threat model, roadmap, checklist
|-- .env.example                # Documented environment variables template
|-- Makefile                    # Common developer targets
|-- SECURITY.md                 # Vulnerability reporting and security architecture
|-- Dockerfile                  # Multi-stage non-root control plane image
|-- Dockerfile.worker           # Non-root pull-only worker image
|-- Dockerfile.proxy            # Unprivileged Nginx reverse proxy (:8080)
`-- docker-compose.demo.yml     # Local PostgreSQL + LocalStack + API + Proxy stack
```

## Makefile Targets

```bash
make install       # Install base + dev dependencies
make lint          # Run flake8 across backend, core, worker, alembic, scripts
make js-check      # Validate app/dashboard/app.js syntax with Node
make test          # Run pytest suite with coverage
make check         # Run lint + js-check + test
make migrate       # Apply Alembic migrations to head
make run           # Start FastAPI control plane on 127.0.0.1:8000
make worker        # Start pull-only worker agent
make compose-up    # Start full Docker Compose stack
make compose-down  # Stop Docker Compose stack
```

## Dependency Profiles

- `requirements/base.txt`: production runtime dependencies (pinned).
- `requirements/dev.txt`: extends `base.txt` with `pytest`, `pytest-cov`, `flake8`, `pip-audit`.
- `requirements/vulnerable.txt`: intentionally vulnerable profile strictly for demonstrating fail-closed CI gate rejection.

## Production Deployment

- **Kubernetes (Helm):** `infra/helm/sentinelci/` deploys control plane API,
  isolated worker pool, PodDisruptionBudgets, HPA, non-root security contexts,
  and default-deny `NetworkPolicy` manifests (`infra/k8s/network-policies.yaml`).
- **AWS Infrastructure (Terraform):** `infra/terraform/` provisions VPC/subnets,
  RDS PostgreSQL, KMS-encrypted S3 artifacts/logs buckets, and ECR repositories.
- **Ansible:** `ansible/deploy.yml` verifies `/readyz` and performs automatic
  container rollback on failed deployment checks.

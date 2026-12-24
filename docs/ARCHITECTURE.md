# SentinelCI — System Architecture Documentation

**Document Version:** 2.0 (Comprehensive Audit Revision)  
**Last Verified Against Code:** 2026-12-24 (`codex/localstack-dashboard-proof`, commit `c49789a`)

> **Important Distinction:** Section 1–9 document the **verified as-is architecture** currently implemented in this repository. Section 10 documents the **target production architecture** required to evolve SentinelCI into a secure, multi-project CI/CD and DevSecOps platform.

---

## 1. Current System Architecture (As-Is)

SentinelCI currently operates as a **dual-mode DevSecOps evidence and portfolio system** rather than a self-hosted CI/CD execution platform. Pipeline execution is delegated externally to GitHub Actions (primary) and local Jenkins (secondary demo), while SentinelCI provides evidence normalization scripts, a FastAPI + LocalStack artifact/event service, and a static dashboard.

```mermaid
flowchart TB
    subgraph ExternalCI["External CI/CD Runners (Current Execution Plane)"]
        GHA["GitHub Actions<br/>(.github/workflows/ci.yml)<br/>20 Stages on ubuntu-latest"]
        JNK["Local Jenkins<br/>(Jenkinsfile)<br/>11 Stages on host/local agent"]
    end

    subgraph NormLayer["Evidence Normalization & Reporting Scripts"]
        BPR["scripts/build_pipeline_result.py<br/>(Unified JSON + Markdown)"]
        RPT["report.py<br/>(Legacy Trivy TXT Report)"]
        DSC["scripts/discord_notify.py<br/>(Webhook Embed Sender)"]
    end

    subgraph LocalStackRuntime["Local Docker Compose Runtime (docker-compose.demo.yml)"]
        NGX["Nginx Reverse Proxy<br/>(Dockerfile.proxy, :8080 -> :80)"]
        API["FastAPI Service<br/>(app/main.py, :8000)"]
        ANA["Artifact Analyzer<br/>(app/artifact_analysis.py)"]
        AWS["AwsArtifactService<br/>(app/aws_service.py)"]
        LS_S3["LocalStack S3<br/>(sentinelci-artifacts)"]
        LS_SNS["LocalStack SNS<br/>(sentinelci-notifications)"]
        LS_SQS["LocalStack SQS<br/>(sentinelci-events)"]
    end

    subgraph Frontend["Presentation Layer (app/dashboard/)"]
        VCL["Vercel Static Hosting<br/>(Read-Only Portfolio Mode)"]
        LOC["Local FastAPI /dashboard<br/>(Interactive Upload Mode)"]
        STATIC["Committed Static JSON<br/>(data/latest.json, data/history.json)"]
    end

    subgraph ExternalServices["External Services"]
        GHAPI["Public GitHub REST API<br/>(Unauthenticated Browser Fetch)"]
        GHSEC["GitHub Code Scanning<br/>(SARIF Upload)"]
        DISCORD["Discord Webhook API"]
    end

    GHA --> BPR
    GHA --> RPT
    GHA --> GHSEC
    BPR --> DSC --> DISCORD
    JNK --> RPT

    VCL --> STATIC
    VCL --> GHAPI
    LOC --> STATIC
    LOC --> GHAPI
    LOC --> NGX --> API
    API --> ANA
    API --> AWS
    AWS --> LS_S3
    AWS --> LS_SNS --> LS_SQS
```

### Runtime Mode Separation
| Mode | Host / Entrypoint | Capabilities | Limitations |
|---|---|---|---|
| **Hosted Portfolio Mode** | Vercel (`app/dashboard/vercel.json`) | Renders committed `data/latest.json` and `data/history.json`; fetches 5 latest runs from public GitHub REST API | Strictly read-only; no backend API; no database; subject to browser IP GitHub API rate limit (60 req/hr) |
| **Local Demo Mode** | Docker Compose (`http://127.0.0.1:8080/dashboard`) | Serves same static dashboard via FastAPI + Nginx; enables `POST /api/artifacts/upload` backed by LocalStack S3/SNS/SQS | No authentication; LocalStack is a local emulator, not production AWS; uploads do not update main KPI cards |
| **CI Pipeline Mode** | GitHub Actions / Local Jenkins | Executes lint, pytest, `pip-audit`, Docker builds, Trivy scans, normalization, SARIF upload, artifact retention, Discord alert | Single repository (`NR0498/sentinelci`); not a multi-project CI server |

---

## 2. Frontend & Backend Relationships

### Frontend Architecture (`app/dashboard/`)
- **Technology:** Zero-dependency vanilla HTML5 (`index.html`, 227 LOC), CSS3 (`styles.css`, 236 LOC), and ES6+ JavaScript (`app.js`, 234 LOC). No build step, bundler, or frontend framework.
- **Environment Detection (`app/dashboard/app.js:2-4`):**
  - `isLocal = ["localhost", "127.0.0.1"].includes(window.location.hostname)`
  - When local: loads JSON from `/dashboard-assets/data/*` and posts uploads to `window.location.origin`.
  - When hosted (Vercel): loads JSON from `/data/*` (rewritten via `vercel.json`) and blocks uploads with a read-only message.
- **Data Sources Called on Page Load (`refresh()`):**
  1. `GET {dataBase}/latest.json` -> Populates security score, status badge, coverage, release gate, severity counts, Discord status, and vulnerability list.
  2. `GET https://api.github.com/repos/NR0498/sentinelci/actions/runs?per_page=5` -> Populates "Latest workflow" card and "Recent GitHub Actions runs" list.
  3. `GET {dataBase}/history.json` -> Renders inline SVG trend chart (`#trend-chart`).
  4. `GET {localApi}/api/aws/status` (local only) -> Updates sidebar connection badge.

### Disconnected Backend Endpoints
The backend exposes endpoints that the current frontend **never calls** (left over from an earlier dashboard iteration prior to commit `b93da39`):
- `GET /api/artifacts` — not fetched or rendered in `app/dashboard/app.js`.
- `GET /api/notifications` — not fetched or rendered in `app/dashboard/app.js`.
- `GET /users/{user_id}` — unused placeholder stub returning `{"user_id": user_id, "name": "test_user"}`.
- `POST /api/artifacts/upload` — called by `#upload-form`, but only writes a 1-line summary string into `#upload-result` without refreshing `#security-score` or `#finding-list`.

---

## 3. Backend API Structure (`app/main.py`)

FastAPI application (`FastAPI(title="SentinelCI API", version="1.0.0")`) served by Uvicorn on port `8000` (proxied by Nginx on port `8080`).

### Middleware
- **CORS (`app/main.py:34-39`):** `allow_origins=["*"]`, `allow_methods=["*"]`, `allow_headers=["*"]` (unrestricted wildcard).
- **HTTP Request Logger (`app/main.py:44-53`):** Logs incoming method/path and completed status code via Python `logging.StreamHandler`. No request ID, latency timing, or structured JSON format.

### Endpoint Inventory

| Method | Path | Handler | Auth | Request Input | Success Response | Error Handling & Known Issues |
|---|---|---|---|---|---|---|
| `GET` | `/` | `home()` | None | None | `200 {"message": "SentinelCI is running"}` | Static liveness message |
| `GET` | `/health` | `health()` | None | None | `200 {"status": "healthy"}` | Shallow check only; does not verify downstream dependencies |
| `GET` | `/users/{user_id}` | `get_user()` | None | Path `user_id: int` | `200 {"user_id": N, "name": "test_user"}` | **Hardcoded stub**; no user store |
| `GET` | `/api/aws/status` | `aws_status()` | None | None | `200 {"connected": bool, "endpoint", "bucket", "topic_arn", ["error"]}` | Exposes internal endpoint URL & raw exception string on error |
| `POST` | `/api/artifacts/upload` | `upload_artifact()` | None | `multipart/form-data` (`file`) | `200 {"event", "bucket", "key", "filename", "content_type", "uploaded_at", "analysis", "message_id", "s3_uri"}` | `400` if no filename; `503` on AWS error. **No file size limit** (reads entire file into RAM); no auth or rate limit |
| `GET` | `/api/artifacts` | `list_artifacts()` | None | None (`limit` hardcoded to 20) | `200 {"artifacts": [...]}` | `503` on AWS error. N+1 S3 `head_object` calls; lexicographical `MaxKeys=20` breaks recency sorting >20 objects |
| `GET` | `/api/notifications` | `list_notifications()` | None | None (`limit` hardcoded to 10) | `200 {"notifications": [...]}` | `503` on AWS error. Never deletes SQS messages; `VisibilityTimeout=1`; crashes on non-JSON SQS payloads |
| `GET` | `/dashboard` | `dashboard()` | None | None | `200 text/html` (`app/dashboard/index.html`) | Excluded from OpenAPI schema |
| `MOUNT` | `/dashboard-assets` | `StaticFiles` | None | Static asset path | Static files from `app/dashboard/` | Serves `app/dashboard/data/*` and `.vercel/` if present inside container! |

---

## 4. Database & Persistence Architecture

### Current State: **No Database Exists**
There is **no relational database, document store, ORM, schema definition, or migration tool** anywhere in the repository. Persistence is fragmented across three ad-hoc mechanisms:

| Data Type | Current Storage Mechanism | Location | Persistence / Integrity Limitations |
|---|---|---|---|
| Dashboard Latest Result | Git-committed static JSON | `app/dashboard/data/latest.json` | Manually committed snapshot (`commit 5fe4da1`); never updated automatically by CI or API |
| Run History Trend | Git-committed static JSON | `app/dashboard/data/history.json` | 5 hardcoded representative entries (`runs 41–45`) |
| Uploaded Evidence Artifacts | LocalStack S3 bucket + `x-amz-meta-*` object metadata | `sentinelci-artifacts/uploads/<uuid>-<name>` | Ephemeral Docker volume (`sentinelci-localstack-data`); metadata limited to flat strings; no relational indexing |
| Upload Events | LocalStack SQS queue | `sentinelci-events` | Messages never deleted (`receive_message` only); non-indexed; max 10 returned |
| CI Pipeline Artifacts | GitHub Actions artifact storage / Jenkins archive | External (GitHub / `tools/jenkins/home`) | Subject to GitHub retention expiry; inaccessible to SentinelCI API |
| Users, Projects, Pipelines, Policies, Findings, Waivers | **None** | N/A | Does not exist |

---

## 5. Pipeline Execution Lifecycle

### 5.1 GitHub Actions Pipeline (`.github/workflows/ci.yml` — Primary, 20 Stages)
```mermaid
flowchart TD
    S1["Stage 1: Checkout (actions/checkout@v6)"] --> S2["Stage 2: Select Profile & Tags<br/>(safe vs vulnerable; IMAGE_TAG injection risk)"]
    S2 --> S3["Stage 3-4: Python 3.11 + pip install"]
    S3 --> S5["Stage 5: flake8 Lint (id: lint)"]
    S5 --> S6["Stage 6: pytest + coverage.xml (id: tests)"]
    S6 --> S7["Stage 7: pip-audit -> pip-audit-report.json (|| true)"]
    S7 --> S8["Stage 8-9: Build App & Proxy Docker Images"]
    S8 --> S10["Stages 10-12: Trivy Image Scan x3<br/>(table, json, sarif; vuln-type: library)"]
    S10 --> S13["Stage 13: Upload SARIF to GitHub Security"]
    S13 --> S14["Stage 14-15: Print Trivy + report.py (final-report.txt)"]
    S14 --> S16["Stage 16 [if: always()]: build_pipeline_result.py<br/>-> sentinelci-result.json + summary.md"]
    S16 --> S17["Stage 17 [if: always()]: discord_notify.py"]
    S17 --> S18["Stage 18 [if passed & safe & auto_deploy]:<br/>docker compose up -d + verify_localstack.py (BROKEN)"]
    S18 --> S19["Stage 19 [if: always()]: upload-artifact@v4"]
    S19 --> S20["Stage 20 [if: always()]: Enforce Security Gate<br/>(FAIL-OPEN if scans skipped)"]
```

### 5.2 Jenkins Pipeline (`Jenkinsfile` — Secondary, 11 Stages)
- Runs sequentially on `agent any` with `disableConcurrentBuilds()`.
- **Architectural Drift vs. GitHub Actions:**
  - Does **not** run `scripts/build_pipeline_result.py`, SARIF upload, or `scripts/discord_notify.py`.
  - Lints only `app report.py scripts/verify_localstack.py` (omits `build_pipeline_result.py` and `discord_notify.py`).
  - Runs `trivy image` **without** `--vuln-type library`, scanning OS packages as well as Python libraries (unlike GHA).
  - Enforces the gate via `report.py --fail-on-vulns` (using the `10/5` score formula instead of `20/10/3/1`).

---

## 6. Worker & Runner Architecture

- **Current:** SentinelCI has **no proprietary worker or runner subsystem**.
  - GitHub Actions runs jobs on GitHub-managed ephemeral `ubuntu-latest` VMs.
  - Local Jenkins (`scripts/run-jenkins.ps1`) runs `jenkins.war` directly on the developer's Windows host via `java -jar --enable-future-java`, executing build commands directly on the host OS without container sandboxing.
  - Local Ansible (`scripts/run-ansible.ps1`) mounts the entire repository root (`-v ${repoRoot}:/workspace`) into a local Docker container (`sentinelci-ansible:local`).
- **Implication:** SentinelCI cannot currently execute untrusted user pipelines safely. Running user code requires a dedicated control-plane + isolated ephemeral worker architecture (detailed in Section 10).

---

## 7. Security Scanning & Evidence Normalization Architecture

### Current Dual-Path Scanning & Scoring Implementation
SentinelCI currently has **three separate places** implementing vulnerability parsing/scoring, creating architectural inconsistency:

| Component | File | Inputs Supported | Severity Weights | Gate Rule | Known Flaws |
|---|---|---|---|---|---|
| **CI Result Normalizer** | `scripts/build_pipeline_result.py` | Trivy JSON + `pip-audit` JSON + `coverage.xml` | `C:20, H:10, M:3, L:1` | `critical == 0 and high == 0` | **Fail-open** on missing scans; ignores `tests_status`/`lint_status`; defaults all `pip-audit` vulns to `HIGH`; double-counts `CVE` vs `GHSA`/`PYSEC` aliases |
| **API Artifact Analyzer** | `app/artifact_analysis.py` | SentinelCI JSON, Trivy JSON, generic `.txt`/`.log` | `C:20, H:10, M:3, L:1` | `critical == 0 and high == 0` (else `REVIEW` for binary/unrecognized) | **Substring bypass:** `"low"` matches `"follow"`/`"below"`/`"workflow"` returning false `PASS (100)`; negative counts ignored |
| **Legacy Text Reporter** | `report.py` | Trivy JSON only | `C:10, H:5, M:0, L:0` | `critical == 0 and high == 0` (with `--fail-on-vulns`) | Divergent score (`95/100` vs `90/100` for identical vuln); untested |

### Trusted Result Contract (`sentinelci-result.json`, `schema_version: 1`)
Produced by `scripts/build_pipeline_result.py` with top-level keys:
- `schema_version`, `generated_at`
- `project`: `name`, `repository`, `description`
- `run`: `id`, `number`, `attempt`, `event`, `branch`, `commit`, `actor`, `url`, `status`
- `quality`: `coverage_percent`, `tests_status`, `lint_status`
- `security`: `status`, `score`, `counts` (`critical`, `high`, `medium`, `low`), `total_findings`, `findings[]`, `gate` (`passed`, `policy`)
- `delivery`: `image_tag`, `artifact_name`, `discord_configured`

---

## 8. Data Flow & Git Integration

### 8.1 LocalStack Evidence Data Flow
```mermaid
sequenceDiagram
    participant U as User / Script
    participant N as Nginx (:8080)
    participant F as FastAPI (:8000)
    participant A as artifact_analysis.py
    participant S3 as LocalStack S3
    participant SNS as LocalStack SNS
    participant SQS as LocalStack SQS

    U->>N: POST /api/artifacts/upload (multipart file)
    N->>F: Proxy HTTP/1.1 (default 1MB Nginx body cap)
    F->>F: file_object.read() (unbounded in FastAPI)
    F->>A: analyze_artifact(bytes, safe_name, content_type)
    A-->>F: {status, score, vulnerabilities, analyzer}
    F->>S3: upload_fileobj(uploads/<uuid>-<name>, Metadata=analysis-*)
    F->>SNS: publish(TopicArn, Subject, Message=JSON)
    SNS->>SQS: Deliver message to subscribed queue
    F-->>U: 200 OK {s3_uri, message_id, analysis, ...}
```

### 8.2 Git Integration (Current)
- **Inbound:** None. No webhook receiver, no GitHub App, no OAuth.
- **Outbound (Browser):** `app/dashboard/app.js` calls `https://api.github.com/repos/NR0498/sentinelci/actions/runs?per_page=5` directly from the client browser without authentication.
- **CI Native:** `.github/workflows/ci.yml` uses `actions/checkout@v6` and `github/codeql-action/upload-sarif@v4` with `permissions: { contents: read, security-events: write }`.

---

## 9. External Dependencies & Infrastructure Architecture

### Runtime & Tool Dependencies
| Layer | Dependency | Version / Pinning | Risk / Notes |
|---|---|---|---|
| **Python Runtime** | `python:3.11-slim` (`Dockerfile`), Python 3.10.11 (`.venv`), Python 3.11 (GHA) | Floating tag (no `@sha256` digest); minor version drift between local `.venv` (3.10) and Docker/CI (3.11) | Non-deterministic builds across environments |
| **Python Packages** | `fastapi==0.135.3`, `starlette==1.3.1`, `uvicorn[standard]==0.34.2`, `httpx==0.28.1`, `boto3==1.40.76`, `python-multipart==0.0.31`, `requests>=2.32.3`, `filelock>=3.20.1`, `pytest==9.0.3`, `pytest-cov==5.0.0`, `flake8==7.1.2` | Partial pinning (`requests`, `filelock` unpinned); no hashes; dev/test deps shipped in production image | Larger attack surface in prod container |
| **Reverse Proxy** | `nginx:1.27-alpine` (`Dockerfile.proxy`) | Floating tag; runs as root; HTTP-only (`deploy/nginx/default.conf`) | Missing TLS, security headers, rate limiting |
| **Local AWS Emulator** | `localstack/localstack:4.6.0` | Pinned tag (`s3,sns,sqs`) | Local demo only; initialized by `localstack/init-aws.sh` |
| **GitHub Actions** | `actions/checkout@v6`, `actions/setup-python@v6`, `aquasecurity/trivy-action@v0.35.0`, `github/codeql-action/upload-sarif@v4`, `actions/upload-artifact@v4` | Tag-pinned (mutable), not commit-SHA pinned | Supply-chain risk if upstream tag is compromised |
| **Hosting** | Vercel (`app/dashboard/vercel.json`) | Static CDN hosting | Sets `X-Content-Type-Options` & `Referrer-Policy`, missing CSP & `X-Frame-Options` |
| **IaC / Config Mgmt** | Terraform `>= 1.5.0` (`terraform/main.tf`), Ansible `ansible-core==2.18.6` (`tools/ansible/Dockerfile`) | Terraform is 100% mocked (`terraform_data`); Ansible playbook fails default image pull | Not production-usable as written |
| **Local Jenkins** | `tools/jenkins/jenkins.war` (95.49 MB, committed in Git!) | Unverified latest WAR download | Bloat + outdated binary security exposure |

---

## 10. Target Production Architecture (Evolution Blueprint)

To transform SentinelCI into a secure, scalable, multi-project CI/CD and DevSecOps platform while **preserving its Python/FastAPI core and evidence-first contract**, the architecture must evolve into a cleanly separated Control Plane, Execution Plane, and Security Evidence Plane:

```mermaid
flowchart TB
    subgraph Clients["Clients & Integrations"]
        UI["Web Dashboard (SPA)<br/>Auth + RBAC + SSE Logs"]
        GIT["GitHub App / GitLab<br/>(Webhooks + Checks API)"]
        CLI["SentinelCI CLI / API Clients"]
    end

    subgraph ControlPlane["Control Plane (Stateless FastAPI Replicas behind TLS Ingress)"]
        AUTH["AuthN / RBAC Gateway<br/>(OIDC / JWT / Scoped API Keys)"]
        API2["Core API Service<br/>(Projects, Pipelines, Runs, Findings, Waivers)"]
        WH["Webhook Ingress<br/>(HMAC Verification + Dedup)"]
        ORCH["DAG Orchestrator & Policy Gate Engine<br/>(Fail-Closed Policy-as-Code)"]
        SECVAULT["Secrets Broker<br/>(KMS Envelope Encryption)"]
    end

    subgraph DataPlane["Data & Messaging Plane"]
        PG[("PostgreSQL<br/>(Projects, Runs, Steps, Findings,<br/>Waivers, Audit Logs, Policies)")]
        REDIS[("Redis / Queue Broker<br/>(Job Queue + Streams + Rate Limit)")]
        OBJ[("S3 / Object Storage<br/>(Encrypted Artifacts, Logs, SBOMs,<br/>SHA-256 Verified)")]
    end

    subgraph ExecutionPlane["Isolated Execution Plane (Zero-Trust Ephemeral Workers)"]
        W1["Worker Node Pool<br/>(Pull-Only mTLS/JWT Agent)"]
        SBX["Ephemeral Sandbox per Job<br/>(gVisor / Kata / Firecracker)<br/>No Docker Socket, Non-Root,<br/>Dropped Caps, Egress Proxy"]
        SCAN["Unified Scanner Suite<br/>(Trivy OS+Lib+IaC+SBOM,<br/>Semgrep SAST, Gitleaks Secrets)"]
        SCRUB["Log Redactor & Evidence Packager<br/>(Shared Normalization Library)"]
    end

    subgraph Observability["Observability & Notifications"]
        OTEL["OpenTelemetry + Prometheus + Structured JSON Logs"]
        NOTIF["Notification Dispatcher<br/>(GitHub Checks, SARIF, Discord, Slack, Webhooks)"]
    end

    UI --> AUTH --> API2
    CLI --> AUTH
    GIT --> WH --> REDIS
    API2 --> PG
    API2 --> OBJ
    API2 --> SECVAULT
    ORCH --> PG
    ORCH --> REDIS
    W1 -->|"Pull Job (mTLS)"| ORCH
    W1 --> SBX
    SBX --> SCAN --> SCRUB
    SCRUB -->|"Signed Evidence Bundle"| OBJ
    SCRUB -->|"Status + Normalized Result"| ORCH
    ORCH --> NOTIF --> GIT
    ControlPlane --> OTEL
    ExecutionPlane --> OTEL
```

### Target Relational Data Model (PostgreSQL Core Entities)
- `organizations`, `users`, `memberships` (RBAC roles: `owner`, `admin`, `maintainer`, `developer`, `viewer`)
- `git_installations`, `projects`, `repositories`, `environments`
- `pipeline_configs`, `pipeline_runs`, `pipeline_jobs`, `pipeline_steps` (with DAG `depends_on`, state transitions, worker leases, timestamps)
- `security_policies`, `security_findings` (canonical advisory ID + aliases, package/file/line, CVSS, status: `open|fixed|waived|false_positive`), `finding_waivers` (approver, reason, mandatory `expires_at`)
- `artifacts` (SHA-256 digest, S3 key, media type, size, SBOM/provenance flags, retention TTL)
- `secrets` (tenant/project/env scoped, KMS-encrypted ciphertext + DEK reference, rotation metadata)
- `webhook_deliveries` (idempotency & replay defense), `audit_logs` (append-only security audit trail)

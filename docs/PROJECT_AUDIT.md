# SentinelCI — Comprehensive Project & Codebase Audit

**Audit Date:** 2026-12-24  
**Repository:** `NR0498/sentinelci`  
**Audited Branch:** `codex/localstack-dashboard-proof` (commit `c49789a`, 7 commits ahead of `main`)  
**Scope:** Full-repository static inspection of every source file, workflow, script, infrastructure manifest, test suite, and live execution of existing tests (`pytest`) and linters (`flake8`).

> **Epistemic Standard:** Every finding in this document distinguishes between **Verified Facts** (directly observed in code or tool execution), **Documented Intent** (stated in `README.md` / `docs/`), and **Engineering Recommendations**. No code was modified during this audit, and no runtime claims are made beyond what was directly verified.

---

## 1. Executive Summary & Ground Truth

### What SentinelCI Actually Is Today
Despite the name "SentinelCI," the repository **is not currently a standalone CI/CD execution platform**. Rather, it is a **single-repository DevSecOps portfolio demonstration and evidence-normalization layer** consisting of four loosely coupled parts:

1. **External CI/CD Workflows (GitHub Actions + Jenkins):** A 20-stage GitHub Actions workflow (`.github/workflows/ci.yml`) and an 11-stage `Jenkinsfile` that lint, test, dependency-audit (`pip-audit`), Docker-build, container-scan (`Trivy`), normalize evidence, notify Discord, and optionally deploy the repository's own sample FastAPI app.
2. **Evidence Normalization & Reporting CLI Tools:** `scripts/build_pipeline_result.py` (produces `sentinelci-result.json` + `sentinelci-summary.md`), `report.py` (legacy Trivy-to-text report generator), and `scripts/discord_notify.py` (Discord webhook embed publisher).
3. **Sample FastAPI Service + LocalStack AWS Proof (`app/`):** A 125-line FastAPI application (`app/main.py`) with health/stub endpoints, an artifact analyzer (`app/artifact_analysis.py`), and a LocalStack S3/SNS/SQS adapter (`app/aws_service.py`) designed to demonstrate multipart artifact upload, inline security parsing, S3 metadata persistence, and SNS-to-SQS event delivery.
4. **Static Portfolio Dashboard (`app/dashboard/`):** A zero-dependency HTML/CSS/JS dashboard deployed to Vercel that displays committed static JSON snapshots (`data/latest.json`, `data/history.json`), polls the public unauthenticated GitHub Actions API for `NR0498/sentinelci`, and—when run locally against Docker Compose—submits report files to `POST /api/artifacts/upload`.

### Key Reality Check
| Capability | Current State |
|---|---|
| Self-hosted CI/CD pipeline engine, job scheduler, or build runner | **MISSING** (delegated entirely to GitHub Actions / local Jenkins) |
| Multi-project / multi-tenant repository management | **MISSING** (hardcoded to `NR0498/sentinelci`) |
| Relational database or persistent execution history store | **MISSING** (`latest.json` and `history.json` are static git-committed files) |
| Authentication, authorization, RBAC, or user accounts | **MISSING** (`GET /users/{user_id}` returns hardcoded `test_user`) |
| Git webhooks, OAuth/GitHub App, PR status checks | **MISSING** |
| SAST, secret scanning, IaC scanning, SBOM, signing/provenance | **MISSING** (only `pip-audit` SCA and `Trivy` library image scanning exist) |
| Real cloud infrastructure provisioning | **MOCKED** (`terraform/main.tf` uses only `terraform_data` no-op resources) |
| Verified local test suite (`pytest` + `flake8`) | **PASSING** (12/12 tests pass, 76% line coverage on `app/`, 0 flake8 errors; `aws_service.py` is 36% covered and mocked in unit tests) |

### Critical Verified Defects Found During Audit
1. **Fail-Open Security Gate (`scripts/build_pipeline_result.py` + `.github/workflows/ci.yml`):** Verified via execution: when `TEST_STATUS=failure`, `LINT_STATUS=failure`, and scan JSON files are missing (e.g., if lint/tests fail before Trivy runs), `build_pipeline_result.py` computes `run.status = "passed"`, `security.status = "passed"`, `score = 100`, and `gate.passed = True`. Because Stage 16 and Stage 20 run with `if: always()`, the security gate prints `"Security gate passed."` and exits `0`.
2. **False-PASS Substring Bypass in Artifact Analyzer (`app/artifact_analysis.py:86-94`):** Verified via execution: uploading plain text `"Please follow the workflow below"` returns `status: "PASS"`, `score: 100`, `analyzer: "text-report"` because `re.search("low", text, re.IGNORECASE)` matches `"follow"`, `"workflow"`, and `"below"` with no word boundaries and without verifying that any numeric vulnerability count was actually parsed.
3. **GitHub Actions & Jenkins Command/Expression Injection (`.github/workflows/ci.yml:45-47`, `Jenkinsfile:151-199`):** `github.event.inputs.image_tag` is interpolated directly inside a `bash` `run:` block instead of an `env:` variable, enabling shell injection (`CWE-78`). Similarly, `Jenkinsfile` interpolates `params.IMAGE_TAG` directly into `sh`/`bat` commands.
4. **Inconsistent Security Scoring Formulas:** `report.py:119` deducts `10` per Critical and `5` per High (ignoring Medium/Low), yielding `95/100` for `demo/trivy-vulnerable.json` (`final-report-fail.txt`). `app/artifact_analysis.py:13-18` and `scripts/build_pipeline_result.py:10,127` deduct `20/10/3/1`, yielding `90/100` for the exact same `CVE-2021-33503` finding (`app/dashboard/data/latest.json`).
5. **Broken CI Auto-Deploy Verification Stage (`.github/workflows/ci.yml:215-221` + `scripts/verify_localstack.py:10`):** Stage 15 generates `final-report.txt`, but Stage 18 runs `python scripts/verify_localstack.py` without arguments, which looks for `final-report-pass.txt` (an untracked local file not present on GitHub runners) and exits `1`.
6. **Severe Git Repository Hygiene Bloat:** **2,999 files** under `.venv/` (including a 5.17 MB Windows `.pyd` binary), 2 `.pyc` files under `app/__pycache__/`, and a **95.49 MB** `tools/jenkins/jenkins.war` binary are tracked in Git (`git count-objects` reports `114.27 MiB` loose objects), despite `.venv/` being listed in `.gitignore`.

---

## 2. Product Understanding (Phase 2)

### 2.1 Problem Statement & Product Purpose
SentinelCI is designed to solve a real DevSecOps trust and visibility problem: **engineering teams run fragmented quality and security tools (linters, unit test runners, SCA tools, container scanners) whose raw outputs use incompatible schemas, making it hard to enforce consistent release gates or communicate clear risk decisions to developers and stakeholders.**

Its intended evolution—to become a full CI/CD and DevSecOps platform—expands this problem to providing an end-to-end, self-contained system where teams connect source repositories, execute isolated builds/tests/scans automatically on Git events, enforce security policies as release gates, track vulnerability posture over time, and deploy verified artifacts safely.

### 2.2 Intended Users
- **Current (Portfolio/Demo state):** Recruiters, hiring managers, and DevSecOps learners evaluating a reference pipeline (`docs/RECRUITER_GUIDE.md`).
- **Target Production Platform:**
  - **Software Engineers:** Trigger builds on push/PR, inspect failing tests, logs, and prioritized vulnerability remediation actions.
  - **DevSecOps / AppSec Engineers:** Define release-gate policies, triage SAST/SCA/container/secret findings, monitor compliance trends, and audit artifact provenance.
  - **Platform / SRE Engineers:** Manage build runners, deployment targets, secrets, quotas, and platform reliability.
  - **Engineering Leaders / Release Managers:** Review release-gate status, security posture scores, coverage trends, and audit trails.

### 2.3 Core Value Proposition & Differentiation
SentinelCI's strongest architectural idea—already partially realized in `scripts/build_pipeline_result.py` and `app/artifact_analysis.py`—is **evidence-derived, tamper-resistant release decisions**:
- Claimed `PASS`/`FAIL` labels and claimed scores inside raw reports are **ignored**; the platform recomputes severity counts, scores, and gate outcomes directly from raw scanner findings.
- Multiple scanner formats are normalized into a single versioned JSON contract (`schema_version: 1`) that drives downstream surfaces (release gate, dashboard, markdown summary, SARIF, notifications) from one source of truth.
- The release gate is stricter than the numeric score (any Critical or High blocks release even if the score is `90/100`), preventing aggregate scores from masking severe individual risks.

### 2.4 Role of Automation, Security Intelligence, and AI
- **Automation (Partially Implemented):** GitHub Actions and Jenkins automate build, lint, test, SCA, image build, container scan, normalization, and notification for this single repo.
- **Security Intelligence (Minimal):** Limited to normalizing Trivy + `pip-audit` advisories and emitting a static template string (`"Upgrade {package} to {fixed} or later."`). No EPSS/KEV enrichment, reachability analysis, false-positive suppression, or CVE-to-code mapping exists.
- **AI/ML Capabilities (Not Implemented):** There is **zero** AI or ML code anywhere in the repository. Any future AI role (e.g., automated remediation PRs, triage clustering, failure root-cause summarization) should remain strictly subordinate to deterministic policy gates and verified evidence—never replacing deterministic scanners.

### 2.5 User Journey Trace: Supported Today vs. Intended/Missing

#### A. Workflows Actually Supported by Current Code
1. **Local Developer Verification (`README.md` Steps 1–4):**
   - Run `flake8`, `pytest --cov=app`, `pip-audit`, `docker build`, `trivy image`, and `report.py` manually via PowerShell/CLI.
2. **GitHub Actions CI/CD Run (`.github/workflows/ci.yml`):**
   - Triggered on `push` to `main`, `pull_request`, or manual `workflow_dispatch` (`dependency_profile: safe|vulnerable`, `image_tag`, `auto_deploy`).
   - Runs lint -> pytest -> pip-audit -> Docker builds -> 3x Trivy scans -> SARIF upload -> `report.py` -> `build_pipeline_result.py` -> GitHub Step Summary -> optional Discord webhook -> optional (currently broken) LocalStack deploy -> artifact upload -> security gate exit check.
3. **Local Jenkins Demo Run (`Jenkinsfile` + `scripts/run-jenkins.ps1`):**
   - Manually configure a Jenkins pipeline job pointing to the repo's `Jenkinsfile` and trigger `Build with Parameters`. Runs an older subset of stages (no `build_pipeline_result.py`, no SARIF, no Discord).
4. **LocalStack Evidence Upload & Delivery Proof (`docker-compose.demo.yml`):**
   - Start LocalStack + FastAPI + Nginx (`http://127.0.0.1:8080/dashboard`).
   - Upload a `.txt`, `.log`, or `.json` report via the dashboard form or `POST /api/artifacts/upload`.
   - FastAPI parses the file (`analyze_artifact`), uploads bytes + `x-amz-meta-*` metadata to LocalStack S3, publishes `artifact.uploaded` to LocalStack SNS, which fans out to LocalStack SQS.
   - Verify via `scripts/verify_localstack.py` or `scripts/verify-localstack.ps1` (or `GET /api/artifacts` and `GET /api/notifications`).
5. **Public Portfolio Dashboard Viewing (`https://dashboard-sooty-six-33.vercel.app`):**
   - View static committed `latest.json` and `history.json` alongside live unauthenticated GitHub Actions run status for `NR0498/sentinelci`. Upload panel returns read-only notice.
6. **Simulated IaC & Packaged Ansible Syntax Check:**
   - Run `terraform init/validate/plan/apply` on simulated `terraform_data` resources (`terraform/main.tf`).
   - Run `scripts/run-ansible.ps1 -SyntaxCheck` against `ansible/deploy.yml` in a local Docker container (`tools/ansible/Dockerfile`).

#### B. Intended Platform User Journeys Currently Missing
- **User registration, login, session management, MFA, and RBAC:** Completely missing (`GET /users/{user_id}` is a hardcoded stub).
- **Connecting arbitrary Git repositories (GitHub/GitLab/Bitbucket):** Missing; repository `NR0498/sentinelci` is hardcoded in `app/dashboard/app.js:1`, `app/dashboard/index.html:52`, and `scripts/build_pipeline_result.py:130`.
- **Creating/configuring projects and declarative pipelines in SentinelCI:** Missing; no project entity, no pipeline DSL/parser, no UI or API CRUD.
- **Triggering and monitoring live pipeline executions inside SentinelCI:** Missing; no execution engine, log streaming, cancel/retry controls, or webhook ingestion.
- **Persistent vulnerability management & triage:** Missing; findings cannot be assigned, muted/accepted with justification, tracked across commits, or filtered by project/branch.
- **Real deployment workflows & rollbacks:** Missing; `ansible/deploy.yml` references non-existent `docker.io/library/sentinelci-*` images, omits LocalStack/env configuration, and has no health-gated rollout or rollback.
- **Dynamic dashboard updates from uploaded reports or live CI runs:** Broken/disconnected; after commit `b93da39`, the dashboard no longer updates its main KPI cards from uploads and no longer displays `/api/artifacts` or `/api/notifications`, despite `README.md` still claiming it does.

---

## 3. Repository Structure & Codebase Map

| Path | Role | Verified Status / Notes |
|---|---|---|
| `.github/workflows/ci.yml` | Primary 20-stage GitHub Actions pipeline | Functional core, but contains script injection (`image_tag`), fail-open gate, 3x redundant Trivy runs, and broken Stage 18 proof path. |
| `Jenkinsfile` | 11-stage Jenkins declarative pipeline | Out of sync with `ci.yml`; omits `build_pipeline_result.py`, SARIF, Discord; shell injection risk on `IMAGE_TAG`. |
| `app/main.py` | FastAPI HTTP service (125 LOC) | Serves health, stub `/users/{id}`, `/api/aws/status`, `/api/artifacts/upload`, `/api/artifacts`, `/api/notifications`, and static `/dashboard`. No auth, wildcard CORS, no upload limits. |
| `app/aws_service.py` | Boto3 S3/SNS/SQS service (216 LOC) | Hardcoded `test`/`test` fallback creds; N+1 `head_object` calls; broken pagination (>20 objects); SQS messages never deleted; only 36% test coverage. |
| `app/artifact_analysis.py` | Raw text/JSON report parser & scorer (129 LOC) | Good intent (ignores claimed scores), but `_analyze_text` has verified substring false-PASS bug (`"low"` matches `"follow"`/`"below"`/`"workflow"`). |
| `app/dashboard/` | Static vanilla HTML/CSS/JS dashboard + Vercel config | Clean visual design, but reads static `data/latest.json` & `data/history.json`, hardcodes `NR0498/sentinelci`, ignores `/api/artifacts` & `/api/notifications`, swallows fetch errors silently, small 9–10px text, no mobile nav. |
| `app/test_main.py`, `app/test_pipeline_result.py` | Pytest suite (12 tests total) | All 12 pass in 2.46s (76% coverage on `app/`). All AWS calls are monkeypatched; `report.py`, `verify_localstack.py`, `aws_service.py` internals, and JS frontend are untested. |
| `app/requirements.txt`, `requirements.txt` | Python dependencies (duplicated) | Identical 11 packages; mixes runtime deps with dev/test deps (`pytest`, `pytest-cov`, `flake8`); unpinned `requests>=2.32.3` and `filelock>=3.20.1`; no hashes. |
| `app/requirements-vulnerable.txt` | Demo vulnerable dependency profile | Adds `urllib3==1.26.4` (`CVE-2021-33503`) for failure demos. |
| `report.py` | Standalone Trivy JSON -> TXT report CLI (175 LOC) | Uses divergent `10/5` scoring formula (`95/100` vs `90/100`); zero unit tests. |
| `scripts/build_pipeline_result.py` | Evidence normalizer (`sentinelci-result.json` + MD) (243 LOC) | Core value asset, but fail-open on missing scans, ignores test/lint failures in gate, defaults all `pip-audit` severities to `HIGH`, double-counts CVE vs GHSA/PYSEC aliases. |
| `scripts/discord_notify.py` | Discord webhook embed sender (101 LOC) | Clean payload builder; no retries/backoff; no URL scheme/domain validation. |
| `scripts/verify_localstack.py`, `verify-localstack.ps1` | LocalStack E2E verification scripts | Hardcodes `http://127.0.0.1:8080` (Python) and defaults to untracked `final-report-pass.txt`. |
| `scripts/install-tools.ps1`, `run-jenkins.ps1`, `run-ansible.ps1` | Windows-only local demo helpers | Download unverified latest `jenkins.war` over HTTP without checksum verification; Java 26 flag `--enable-future-java`. |
| `Dockerfile`, `Dockerfile.proxy`, `deploy/nginx/default.conf` | Container & reverse proxy definitions | App runs as non-root `appuser` (good), but ships test tools & tests, lacks `HEALTHCHECK`, unpinned base digests; Nginx runs HTTP-only with no security headers or rate limiting. |
| `docker-compose.demo.yml`, `localstack/init-aws.sh` | Local 3-container demo stack | Works for local proof; `app` and `proxy` lack healthchecks; hardcoded `test` AWS credentials. |
| `ansible/deploy.yml`, `ansible/inventory.ini.example` | Docker host deployment playbook | Broken default image registry (`docker.io/library/sentinelci-*`), omits LocalStack/env vars, exposes port 8000 directly, zero-downtime/rollback missing. |
| `terraform/main.tf`, `variables.tf`, `outputs.tf` | Simulated Terraform config | 100% mocked via `terraform_data`; provisions no real resources; untracked local `terraform.tfstate` on disk. |
| `demo/`, `proof/` | Sample scan fixtures & screenshots | Useful demo fixtures; `proof/README.md` still cites outdated `"7 tests passed"` (actual count is 12). |
| `.venv/`, `tools/jenkins/jenkins.war`, `app/__pycache__/` | Tracked build/runtime artifacts in Git | **Severe technical debt:** 2,999 `.venv` files + 95.49 MB `jenkins.war` + `.pyc` files committed to Git history. |

---

## 4. Feature Implementation Audit (Phase 3)

Status legend:
- **COMPLETE:** Fully implemented and verified end-to-end.
- **PARTIAL:** Implemented with functional core, but missing critical production requirements.
- **BROKEN:** Exists in code/config, but fails or behaves incorrectly in real scenarios.
- **MOCKED:** Uses simulated data, static files, or stubbed responses.
- **MISSING:** Required platform capability has not been implemented.
- **UNVERIFIED:** Implementation exists, but requires external infrastructure/runtime testing not executed here.

### Category A: CI/CD Engine

| Feature | Current Implementation | Files / Modules | Status | Identified Problems | Missing Functionality | Required Improvements | Dependencies / Blockers | Verification Method |
|---|---|---|---|---|---|---|---|---|
| **Pipeline Orchestration** | External GitHub Actions workflow + Jenkinsfile for this repo only | `.github/workflows/ci.yml`, `Jenkinsfile` | **PARTIAL** | No internal orchestrator; GHA and Jenkinsfile are out of sync (20 vs 11 stages) | Platform-owned DAG orchestrator, state machine, multi-project pipeline execution | Build SentinelCI control-plane orchestrator (or managed runner adapter) with persistent run state machine | Database, Queue/Broker, Worker Engine | End-to-end multi-stage pipeline execution test with crash recovery |
| **Pipeline Configuration** | Hardcoded GHA YAML & Groovy Jenkinsfile | `.github/workflows/ci.yml`, `Jenkinsfile` | **PARTIAL** | No `.sentinelci.yml` schema or parser; inputs limited to 3 demo params | Declarative YAML pipeline spec, JSON Schema validation, matrix/conditionals, versioning | Design & implement versioned `.sentinelci.yml` parser and validator | Core domain model | Schema validation unit tests + invalid config rejection tests |
| **Workflow Execution** | Executed by GitHub runners / local Jenkins | `.github/workflows/ci.yml`, `Jenkinsfile` | **PARTIAL** | No SentinelCI-managed execution engine; script injection via `image_tag` | Isolated ephemeral job execution engine, step streaming, timeouts, cancellation | Implement containerized worker execution daemon with strict timeouts and cancellation | Container runtime / sandbox | Execute real multi-step repos in isolated containers; verify cancel & timeout |
| **Job Scheduling & Dependency Management** | Single linear job `devsecops-demo` in GHA; sequential stages in Jenkins | `.github/workflows/ci.yml:36`, `Jenkinsfile:33` | **MISSING** | No DAG scheduler, no job queue, no concurrency control per project | Topological DAG scheduler, priority queues, per-tenant concurrency quotas, `needs:` dependencies | Build DB-backed job queue + DAG scheduler with lease/heartbeat | Database, Redis/Queue | Concurrency & DAG dependency ordering integration tests |
| **Build Automation** | `docker build` for app & proxy in GHA/Jenkins | `Dockerfile`, `Dockerfile.proxy`, `.github/workflows/ci.yml:112-130` | **PARTIAL** | Ships dev/test deps in prod image; no BuildKit cache; no multi-arch | Reusable build runners, rootless image building (BuildKit/Kaniko), registry push with auth | Switch to rootless BuildKit/Kaniko builds, multi-stage `Dockerfile`, registry credential brokering | Worker isolation, Registry auth | Build clean multi-stage image; verify no dev deps or test files inside |
| **Test Automation** | `flake8` + `pytest --cov=app` in GHA/Jenkins | `app/test_main.py`, `app/test_pipeline_result.py`, `pytest.ini` | **PARTIAL** | `build_pipeline_result.py` ignores `TEST_STATUS` & `LINT_STATUS` in release gate | JUnit XML ingestion, test trend tracking, flaky test detection, gate enforcement on test failures | Parse JUnit XML + coverage XML; fail gate whenever lint or tests fail | Result normalizer update | Negative CI test confirming failing unit test fails the overall gate |
| **Artifact Management** | GHA `upload-artifact@v4` + LocalStack S3 upload via FastAPI | `app/aws_service.py`, `app/main.py:80-105`, `.github/workflows/ci.yml:223-239` | **PARTIAL** | Unbounded upload memory read; N+1 `head_object`; broken pagination >20 objects; no retention/signing | Streaming uploads, size/MIME limits, presigned URLs, SHA-256 checksums, tenant-scoped buckets, retention TTL | Stream uploads to S3 with size cap + checksum; store artifact index in DB | Database, Auth, S3 | Upload 100+ artifacts, verify pagination, size rejection, checksum integrity |
| **Deployment Automation** | `docker compose up -d` in CI; `ansible/deploy.yml` for Docker host | `.github/workflows/ci.yml:215-221`, `ansible/deploy.yml` | **BROKEN** | CI Stage 18 calls `verify_localstack.py` looking for missing `final-report-pass.txt`; Ansible pulls non-existent `docker.io/library/sentinelci-*` and omits env vars | Real environment promotion, health-gated rollouts, automated rollback, K8s/cloud deploy adapters | Fix CI proof file path; rewrite Ansible/deploy targets with real registry, health checks, rollback | Registry, Target infra | Deploy to staging host, simulate unhealthy release, verify auto-rollback |
| **Pipeline Caching** | None (`.pip-audit-cache` exists locally only, untracked) | `.gitignore:5` | **MISSING** | Fresh pip install & Docker build on every run; 3x Trivy DB downloads | Scoped build/dependency cache with content-hash keys and tenant isolation | Implement tenant-isolated cache service / BuildKit registry cache | Storage backend, Tenant isolation | Measure cold vs warm run latency; verify cross-tenant cache isolation |
| **Execution History** | Static committed `app/dashboard/data/history.json` (runs 41–45) | `app/dashboard/data/history.json`, `app/dashboard/app.js:150-154` | **MOCKED** | Hardcoded 5-entry array; never updated by CI or API | Persistent DB-backed run/job/step history with filtering, pagination, and audit logs | Persist every run & normalized result in PostgreSQL; expose paginated API | Database, API | Trigger multiple runs; query history API with filters and pagination |
| **Pipeline Failure Recovery** | None (`if: always()` in GHA only runs reporting) | `.github/workflows/ci.yml:177-242` | **MISSING** | Crashed/stuck runs have no retry, resume, lease expiry, or dead-letter handling | Step/job retry policies, worker heartbeat timeout + automatic requeue, idempotency keys | Add worker leases, heartbeat reaper, configurable step retries, DLQ | Queue, DB, Workers | Kill worker mid-job; verify lease expiry and clean requeue/failure state |
| **Parallel Execution** | None (strictly sequential single job) | `.github/workflows/ci.yml`, `Jenkinsfile` | **MISSING** | Trivy even runs 3x sequentially; no matrix or parallel fan-out | Parallel stage/job execution, matrix builds, multi-worker horizontal scaling | Add parallel DAG execution in scheduler and multi-worker pool | DAG scheduler, Worker pool | Execute 4 parallel jobs concurrently; verify wall-clock speedup & isolation |
| **Environment Management** | Static `safe`/`vulnerable` demo choice param | `.github/workflows/ci.yml:10-18` | **MISSING** | No dev/staging/prod environments, approval gates, or env-scoped secrets | Environment definitions, manual approval gates, branch protection rules, per-env secrets | Implement Environment model, deployment protection rules, env-scoped encrypted secrets | DB, Auth/RBAC, Secrets vault | Verify prod deploy blocks until authorized approver signs off |

### Category B: Source Control Integration

| Feature | Current Implementation | Files / Modules | Status | Identified Problems | Missing Functionality | Required Improvements | Dependencies / Blockers | Verification Method |
|---|---|---|---|---|---|---|---|---|
| **GitHub/GitLab Integration** | Unauthenticated browser fetch to `api.github.com` for one repo; GHA YAML | `app/dashboard/app.js:88-118`, `.github/workflows/ci.yml` | **PARTIAL** | Hardcoded `NR0498/sentinelci`; 60 req/hr unauthenticated rate limit; no GitLab support | GitHub App installation + OAuth, GitLab OAuth/PAT, provider abstraction layer | Build server-side GitHub App integration (JWT + installation tokens) & provider interface | Backend DB, Secrets KMS | Connect test org & repos via GitHub App; verify token refresh & rate limits |
| **Repository Connection** | Hardcoded constant | `app/dashboard/app.js:1` | **MISSING** | Cannot connect, list, sync, or disconnect repositories | Repo discovery UI/API, webhook auto-registration, default branch sync | Implement `/api/projects` & `/api/integrations/github/repos` CRUD + webhook setup | GitHub App, Auth, DB | Connect/disconnect private & public repos via API/UI |
| **Webhook Processing** | None (Discord outbound webhook only) | N/A | **MISSING** | No inbound Git webhook endpoint, signature validation, or replay protection | `POST /api/webhooks/github` with HMAC-SHA256 verification, delivery ID dedup, async enqueue | Build signature-verified webhook receiver with idempotent event log | Queue, DB, GitHub App | Send valid, forged-signature, and replayed webhook payloads; assert 202/401/200 dedup |
| **Branch & Commit Management** | Read-only display of `head_branch`/`head_sha` from GitHub API | `app/dashboard/app.js:97-115` | **PARTIAL** | Only displays last 5 runs of one repo; no commit-level diff/history tracking | Branch filtering, commit status tracking, ref-based trigger rules, shallow secure git clone | Persist branches/commits per project; enforce ref filter rules before scheduling | DB, Webhook processor | Push to feature vs main branch; verify correct branch-scoped pipeline triggers |
| **Pull Request Workflows** | GHA `on: pull_request` runs CI; no PR comment/check-run API | `.github/workflows/ci.yml:7` | **PARTIAL** | No Check Runs API reporting, no PR summary comment, no fork-PR security isolation | GitHub Checks API status/annotations, PR security summary comment, fork PR policy gating | Publish GitHub Check Runs & SARIF/PR comments; isolate untrusted fork PRs from secrets | GitHub App, Security gate | Open PR with vulnerable dep; verify Check Run fails and blocks merge |
| **Commit-Triggered Pipelines** | Handled by GitHub Actions externally | `.github/workflows/ci.yml:4-6` | **PARTIAL** | SentinelCI itself cannot trigger pipelines on commits | Webhook -> pipeline resolution -> job enqueue on push/tag/PR | Wire verified `push`/`pull_request` webhook events into SentinelCI scheduler | Webhook processor, Orchestrator | Push commit to connected repo; verify SentinelCI creates & executes run |
| **Repository Permissions** | None | N/A | **MISSING** | Anyone reaching FastAPI can upload/read; no mapping of Git repo permissions to platform roles | Map org/team/repo roles (Owner/Maintainer/Developer/Viewer) to SentinelCI RBAC | Enforce RBAC middleware on every project/run/artifact/secret endpoint | Auth/RBAC, Git provider sync | Attempt cross-project read/trigger as unauthorized user; assert HTTP 403 |
| **Secure Access Token Management** | None (Discord webhook stored as GHA secret) | `.github/workflows/ci.yml:211` | **MISSING** | No encrypted token vault, short-lived installation token minting, or token rotation | Envelope-encrypted provider tokens (KMS/AES-256-GCM), ephemeral per-job clone tokens | Store encrypted GitHub App private key; mint short-lived scoped tokens per job | KMS / Secrets Manager | Verify tokens encrypted at rest, never logged, expire after job completion |

### Category C: DevSecOps and Security

| Feature | Current Implementation | Files / Modules | Status | Identified Problems | Missing Functionality | Required Improvements | Dependencies / Blockers | Verification Method |
|---|---|---|---|---|---|---|---|---|
| **SAST** | None (`flake8` is a style linter, not SAST) | `.github/workflows/ci.yml:82` | **MISSING** | No static security code analysis (e.g., Semgrep, Bandit, CodeQL) | Multi-language SAST scanner stage (Semgrep/Bandit) emitting SARIF into normalizer | Integrate Semgrep/Bandit into pipeline runner and normalize findings into result schema | Pipeline runner, Normalizer | Scan repo with seeded SQLi/cmd-injection fixture; verify detection & gate failure |
| **SCA (Software Composition Analysis)** | `pip-audit` on `requirements*.txt` | `.github/workflows/ci.yml:90-110`, `scripts/build_pipeline_result.py:72-97` | **PARTIAL** | Python-only; `pip-audit` lacks severity field so all findings default to `HIGH`; exit code swallowed with `\|\| true`; double-counted with Trivy | Multi-ecosystem SCA (npm, Go, Java, Python lockfiles), real CVSS severity enrichment, alias deduplication (`CVE` <-> `GHSA` <-> `PYSEC`) | Normalize aliases during deduplication; fetch/map CVSS severity; fail on scanner execution error | Normalizer refactor | Scan known vulnerable lockfiles; verify exact severity & zero duplicate counts |
| **Secret Scanning** | None | N/A | **MISSING** | No Gitleaks/TruffleHog scanning on commits, diffs, or logs | Pre-build secret scanning (Gitleaks/TruffleHog) + real-time log redaction | Add Gitleaks scan stage + streaming secret scrubber in runner log collector | Runner, Normalizer | Commit synthetic AWS/GitHub token pattern to test branch; assert blocked + redacted |
| **Container Image Scanning** | `aquasecurity/trivy-action@v0.35.0` in GHA; `trivy image` in Jenkins | `.github/workflows/ci.yml:132-167`, `Jenkinsfile:191-208` | **PARTIAL** | GHA runs Trivy 3x redundantly and sets `vuln-type: library` (skips OS CVEs!); Jenkins scans OS+lib (inconsistent); ignores unfixed CVEs silently | Single scan converted to JSON+SARIF+table; scan both OS & library packages; report unfixed CVEs separately | Run Trivy once (`json`), convert to SARIF/table; scan `os,library`; track unfixed findings explicitly | Pipeline update | Scan vulnerable base image + app dep; verify OS and library CVEs both captured |
| **Infrastructure-as-Code (IaC) Scanning** | None | `terraform/`, `Dockerfile`, `ansible/` | **MISSING** | `Dockerfile`, `terraform/`, `docker-compose`, and `ansible/` are never security-scanned | Trivy config / Checkov / Hadolint scanning for Terraform, Dockerfile, K8s, Compose | Add `trivy config` / Checkov stage into pipeline & normalizer | Runner, Normalizer | Introduce insecure Dockerfile (`USER root`) & TF rule; verify IaC findings reported |
| **Dependency Vulnerability Detection** | `pip-audit` + Trivy library scan | `.github/workflows/ci.yml:90-167`, `scripts/build_pipeline_result.py` | **PARTIAL** | Fails open if scanner crashes or output missing; only scans `requirements.txt` | Fail-closed scanner execution check; lockfile enforcement; transitive dependency tree visibility | Require non-empty valid scanner output or mark run `ERROR`/`FAILED` (fail-closed) | Normalizer | Delete/corrupt scan output; verify gate fails closed with explicit scanner error |
| **CVE Identification** | Extracts `VulnerabilityID` (Trivy) and `id` + `aliases` (`pip-audit`) | `scripts/build_pipeline_result.py:51-97`, `report.py:41-69` | **PARTIAL** | Does not unify `CVE` IDs with `GHSA`/`PYSEC` aliases; `report.py` duplicates logic | Canonical CVE/GHSA/OSV ID resolution + advisory links + EPSS/KEV metadata | Build canonical advisory resolver mapping aliases into one unified finding ID | Normalizer | Feed overlapping Trivy (`CVE-...`) and pip-audit (`GHSA-...` aliasing same CVE); verify count = 1 |
| **Vulnerability Severity Classification** | Maps to `critical/high/medium/low/unknown` | `scripts/build_pipeline_result.py:11,30-32`, `app/artifact_analysis.py:6` | **PARTIAL** | `pip-audit` defaults every finding to `HIGH`; `report.py` & `build_pipeline_result.py` use different weights (`10/5` vs `20/10/3/1`) | CVSS v3.1/v4 vector & score preservation; single unified scoring module | Consolidate scoring into one shared Python package used by API, CLI, and CI | Shared library module | Verify identical input produces identical score across CLI, API, and CI |
| **Security Reporting** | `sentinelci-result.json`, `sentinelci-summary.md`, `final-report.txt`, SARIF upload | `scripts/build_pipeline_result.py`, `report.py`, `.github/workflows/ci.yml:169-175` | **PARTIAL** | Two competing report generators (`report.py` vs `build_pipeline_result.py`); SARIF only covers Trivy | Unified report schema covering SAST/SCA/Container/Secrets/IaC; PDF/JSON/SARIF export | Deprecate divergent logic in `report.py` (delegate to shared normalizer); combine SARIF | Shared normalizer | Validate generated JSON against JSON Schema and SARIF against SARIF 2.1.0 schema |
| **Remediation Recommendations** | Static 1-line template (`Upgrade {pkg} to {fixed}`) | `scripts/build_pipeline_result.py:42-46`, `report.py:80-93` | **PARTIAL** | Generic boilerplate; no breaking-change awareness, patch diffs, or PR automation | Contextual remediation (direct vs transitive dep path, fixed version range, optional PR generation) | Enrich findings with dependency path & remediation metadata | SCA/SAST integration | Verify actionable upgrade path generated for direct and transitive findings |
| **Security Policy Enforcement** | Hardcoded `critical > 0 or high > 0` check | `scripts/build_pipeline_result.py:129,165`, `app/artifact_analysis.py:27-37` | **BROKEN** | **Fail-open** when scan files are missing or tests/lint fail; policy is hardcoded, not configurable | Policy-as-code engine (YAML/OPA/Rego) with severity thresholds, coverage floors, expiry-dated waivers | Make gate fail-closed on missing evidence/test failure; add configurable policy engine + auditable waivers | Normalizer, DB | Run fail-closed test matrix (missing scan, failed test, low coverage, expired waiver) |
| **Pipeline Security Gates** | Stage 20 Python snippet in GHA; `--fail-on-vulns` in Jenkins | `.github/workflows/ci.yml:241-249`, `Jenkinsfile:222` | **BROKEN** | GHA Stage 20 passes even if Stage 5/6 failed and scans never ran; `artifact_analysis.py` false-PASS on `"follow"`/`"below"` | Atomic fail-closed gate requiring all mandatory stages (`lint`, `test`, `sca`, `sast`, `container`, `secrets`) to succeed | Enforce mandatory evidence checklist in gate evaluator; fix regex word-boundary bug | Normalizer, Policy engine | Regression test suite verifying every fail-closed condition blocks release |
| **SBOM Generation** | None | N/A | **MISSING** | No CycloneDX or SPDX SBOM generated for builds or images | Automated CycloneDX/SPDX SBOM generation (Syft/Trivy SBOM) archived per build | Add SBOM generation step and persist SBOM artifacts linked to image digest | Runner, Artifact store | Build image, generate CycloneDX JSON, validate with CycloneDX schema validator |
| **Supply-Chain Security** | None (unpinned GHA tags, unpinned pip ranges, unverified `jenkins.war` download) | `.github/workflows/ci.yml`, `app/requirements.txt`, `scripts/install-tools.ps1` | **MISSING** | Mutable action tags (`@v6`), unpinned deps (`>=`), no lockfile hashes, no base image digests | SHA-pinned actions, hash-locked dependencies (`uv`/`pip-compile`), digest-pinned base images, SLSA provenance | Pin all actions/images/deps; enforce lockfile verification in CI | CI & build tooling | Automated check verifying zero unpinned external actions/images/deps |
| **Artifact Integrity & Provenance** | S3 upload returns `s3_uri` without hash or signature | `app/aws_service.py:100-133` | **MISSING** | No SHA-256 digest verification, no Cosign/Sigstore signing, no SLSA attestation | SHA-256 checksums on all artifacts, Cosign keyless image signing & verification before deploy | Compute/verify SHA-256 for artifacts; sign container images with Cosign + attest SBOM | Registry, KMS/OIDC | Verify tampered image/artifact is rejected prior to deployment |

### Category D: Frontend and User Experience

| Feature | Current Implementation | Files / Modules | Status | Identified Problems | Missing Functionality | Required Improvements | Dependencies / Blockers | Verification Method |
|---|---|---|---|---|---|---|---|---|
| **Dashboard** | Single-page vanilla HTML/CSS/JS observability view | `app/dashboard/index.html`, `app.js`, `styles.css` | **PARTIAL** | Reads static committed `latest.json`/`history.json`; does not refresh KPIs after upload; hardcoded to 1 repo | Dynamic API-driven multi-project dashboard with live refresh & auth | Connect dashboard to authenticated SentinelCI backend APIs (remove static JSON reliance) | Backend API, Auth, DB | E2E Playwright test verifying live backend data renders accurately |
| **Project Management** | None | N/A | **MISSING** | No project list, creation wizard, repo selector, or settings view | Multi-project switcher, repo connection wizard, project configuration UI | Build project management views & forms (evaluate moving to React/Next.js or structured SPA) | Backend Project API | E2E test: create project, connect repo, edit settings, archive project |
| **Pipeline Visualization** | Static 5-box CSS diagram (`Evidence flow architecture`) | `app/dashboard/index.html:142-163` | **MOCKED** | Purely static hardcoded HTML marketing diagram; does not reflect real pipeline stages/status | Interactive DAG/stage execution graph showing live per-step status, durations, and dependencies | Render real run stage/job graph from backend run state API | Orchestrator API | E2E test verifying active/passed/failed stages reflect live backend status |
| **Execution Monitoring** | Fetches last 5 runs from public GitHub API | `app/dashboard/app.js:88-118` | **PARTIAL** | Unauthenticated 60/hr limit; fails silently leaving `"Loading"` forever; no live logs or cancel/retry | Real-time run status (SSE/WebSocket), live log streaming, step timings, retry/cancel buttons | Implement backend run proxy/store + SSE log streaming + action controls | Orchestrator, Auth | Stream logs during live run; verify cancel button terminates job |
| **Security Dashboards** | Renders severity counts, gate box, and static 5-run SVG trend chart | `app/dashboard/app.js:21-46,120-148` | **PARTIAL** | Trend chart is static mocked `history.json`; empty history produces malformed SVG | Filterable multi-repo posture dashboard, MTTR metrics, real DB-backed historical trends | Query aggregated metrics from DB; add empty/error states and date-range filters | DB, Analytics API | Verify chart accurately reflects real multi-run database history |
| **Vulnerability Management** | Read-only list of findings from `latest.json` | `app/dashboard/app.js:48-75` | **PARTIAL** | No search, filter, sort, status triage (`open/accepted/fixed`), SLA tracking, or detail drawer | Interactive findings table with severity/scanner/status filters, waiver workflow, audit trail | Build findings triage UI backed by `/api/findings` CRUD + RBAC waiver approval | Findings DB, RBAC | E2E test: filter findings, submit time-bound waiver, verify audit log entry |
| **Logs and Reports** | Links out to GitHub Actions; no in-app log viewer or report download | `app/dashboard/index.html:50-55` | **MISSING** | `/api/artifacts` and `/api/notifications` are not even rendered in the current UI despite README claims | In-app searchable ANSI log viewer, downloadable JSON/SARIF/SBOM/PDF reports, artifact browser | Re-integrate artifact & notification views backed by DB/S3 + streaming log viewer | Log store, Artifact API | View live & historical step logs; download signed report artifact |
| **User Settings** | None | N/A | **MISSING** | No user profile, API keys, notification channels, or team/RBAC settings | Account settings, PAT/API key management, Slack/Discord/webhook config, team members | Build user/org/project settings pages with RBAC enforcement | Auth, RBAC, Secrets API | E2E test: rotate API key, configure notification channel, invite team member |
| **Responsive Design** | Desktop/tablet/mobile CSS media queries | `app/dashboard/styles.css:206-236` | **PARTIAL** | At `<=760px`, `nav { display: none; }` removes navigation with no hamburger menu; 9–10px fonts hurt readability | Mobile navigation drawer, readable typography (>=12px meta, >=14px body), WCAG AA contrast | Add accessible mobile menu; fix 9–10px font sizes & footer contrast (`#606c74` fails AA) | Frontend refactor | Responsive Playwright + axe-core WCAG 2.1 AA audit at 375px, 768px, 1440px |
| **Loading, Error, and Empty States** | Basic `"Loading..."` strings and upload result banner | `app/dashboard/app.js:186-219` | **BROKEN** | `Promise.allSettled` silently logs failures to console; failed GitHub API or JSON fetch leaves UI stuck on `"Loading"` permanently | Explicit error banners with retry actions, skeleton loaders, actionable empty states | Handle every rejected promise visibly in UI; add per-panel error/retry & empty states | Frontend update | Simulate 429/500 API failures; assert clear error messages & working retry |

### Category E: Platform and Infrastructure

| Feature | Current Implementation | Files / Modules | Status | Identified Problems | Missing Functionality | Required Improvements | Dependencies / Blockers | Verification Method |
|---|---|---|---|---|---|---|---|---|
| **Docker Support** | `Dockerfile`, `Dockerfile.proxy`, `docker-compose.demo.yml` | `Dockerfile`, `Dockerfile.proxy`, `docker-compose.demo.yml` | **PARTIAL** | App image includes test deps & test files; no `HEALTHCHECK` on app/proxy; unpinned image digests; Nginx HTTP-only | Multi-stage hardened images, digest pinning, container healthchecks, non-root Nginx (`nginxinc/nginx-unprivileged`) | Refactor to multi-stage build excluding tests/pytest/flake8; add healthchecks & TLS | Build tooling | Inspect image contents, run Trivy `os,library`, verify non-root & healthy state |
| **Kubernetes Integration** | None | N/A | **MISSING** | No K8s manifests, Helm charts, NetworkPolicies, or ephemeral pod runners | Helm/Kustomize deployment manifests, K8s Job/Pod runner driver, PodSecurityStandards (`restricted`) | Create Helm chart + K8s runner executor with strict `SecurityContext` & NetworkPolicies | Target K8s cluster | Deploy to kind/k3s/EKS; run K8s job isolation & rollout tests |
| **Worker Architecture** | None (relies on GHA / local Jenkins) | N/A | **MISSING** | No worker daemon, registration protocol, mTLS auth, or job execution loop | Stateless pull-based worker agent authenticating via short-lived mTLS/JWT tokens | Build worker service that polls queue, executes job in sandbox, streams logs/artifacts | Queue, Control plane, Sandbox | Register 3 workers, dispatch 10 concurrent jobs, verify clean lifecycle |
| **Execution Isolation** | None (SentinelCI doesn't run user code yet; local Jenkins runs directly on host OS!) | `scripts/run-jenkins.ps1` | **MISSING** | Local Jenkins executes arbitrary repo scripts directly on developer host with full host privileges | Ephemeral container/microVM sandboxing (gVisor/Kata/Firecracker), no Docker socket mount, dropped Linux caps, read-only rootfs, egress policy | Implement ephemeral sandboxed execution per job with seccomp/AppArmor + resource cgroups + egress proxy | Worker engine | Run container escape / privilege escalation / metadata-SSRF test suite; assert blocked |
| **Queue Management** | LocalStack SQS used only to echo SNS upload notifications | `app/aws_service.py:194-216`, `localstack/init-aws.sh` | **PARTIAL** | SQS messages are never deleted (`VisibilityTimeout=1`), no DLQ, no job queue | Production job queue (Redis Streams/BullMQ/Celery or SQS+DLQ) with visibility/ACK/DLQ | Implement durable job queue with ACK, retry backoff, and dead-letter queue | Broker infra | Enqueue 1,000 jobs; simulate worker crash; verify at-least-once delivery & DLQ routing |
| **Resource Management** | None (no CPU/RAM/disk/timeout limits anywhere) | `docker-compose.demo.yml`, `app/main.py` | **MISSING** | Unbounded file upload memory read (`file_object.read()`); no container resource limits | Upload size caps, API rate limiting, per-job CPU/RAM/PID/disk/time quotas | Enforce FastAPI/Nginx upload limits & rate limits; configure container cgroup quotas | Infra, Worker engine | Run memory/fork-bomb/large-upload DoS tests; verify graceful termination |
| **Secrets Management** | GHA secret for Discord; hardcoded `test`/`test` AWS defaults | `app/aws_service.py:41-47`, `docker-compose.demo.yml:36-37` | **BROKEN** | Silent fallback to hardcoded `test` creds and `localhost:4566`; no secrets vault for projects/pipelines | Encrypted project/env secret store (KMS/Vault envelope encryption), runtime injection, log redaction | Remove insecure fallbacks outside dev mode; build KMS-backed secret vault + log masker | KMS/Vault, DB, RBAC | Verify secrets encrypted at rest, injected only to authorized jobs, redacted from logs |
| **Logging & Monitoring** | Basic Python `logging.StreamHandler` request logger | `app/main.py:13-53` | **PARTIAL** | Plaintext unstructured logs; no correlation/request IDs; no Prometheus metrics, OpenTelemetry traces, or alerts | Structured JSON logs with trace IDs, `/metrics` Prometheus endpoint, OTel tracing, alerting rules | Add `structlog`/JSON logging, request ID middleware, OTel instrumentation, dashboards/alerts | Observability stack | Verify JSON logs with trace IDs, scrape `/metrics`, trigger synthetic alert |
| **Horizontal Scalability** | Single-instance container; N+1 S3 metadata calls; fresh boto3 client per request | `app/aws_service.py:39-48,149-191` | **BROKEN** | Creating boto3 client per request + N+1 `head_object` + `MaxKeys=20` sorting fails under modest scale | Connection pooling, stateless horizontally scalable API pods, DB-indexed metadata, autoscaled workers | Reuse boto3 clients; move metadata to indexed Postgres; autoscale API & worker replicas | DB, Queue, K8s | Load test API at 100 RPS & 50 concurrent jobs; verify p95 latency & zero errors |
| **Failure Recovery** | None (Terraform mocked; Ansible stops containers before start) | `ansible/deploy.yml:47-55`, `terraform/main.tf` | **MISSING** | Downtime on deploy; no DB backups/PITR; no circuit breakers or retry logic on external calls | Automated DB backups/restore drills, rolling/blue-green deploys, HTTP/queue retry policies | Add automated backup/restore verification, rolling deploys with readiness probes, retries | DB, Infra | Execute backup restore drill & simulated pod/AZ failure; verify RPO/RTO |

---

## 5. Verified Code Bugs, Discrepancies, and Technical Debt

### 5.1 Verified Behavioral Bugs
1. **Fail-Open Security Gate (`scripts/build_pipeline_result.py:117-130`, `.github/workflows/ci.yml:177-249`):**
   - `parse_trivy()` and `parse_pip_audit()` return `[]` if files do not exist (`read_json()` returns `{}`).
   - `build_result()` computes `status = "failed" if counts["critical"] or counts["high"] else "passed"`, ignoring `tests_status`, `lint_status`, and missing scan artifacts.
   - **Verified output:** Running `build_result()` with `TEST_STATUS=failure`, `LINT_STATUS=failure`, and non-existent scan paths returned `run.status='passed'`, `security.status='passed'`, `score=100`, `gate.passed=True`.
2. **False-PASS Text Analyzer Substring Match (`app/artifact_analysis.py:86-94`):**
   - `has_counts = any(re.search(severity, text, re.IGNORECASE) for severity in SEVERITIES)` has no word boundaries (`\b`) and does not check whether `_extract_text_count` actually matched a numeric pattern.
   - **Verified output:** `analyze_artifact(b"Please follow the workflow below", "notes.txt", "text/plain")` returned `{'status': 'PASS', 'score': 100, 'vulnerabilities': {'critical': 0, 'high': 0, 'medium': 0, 'low': 0}, 'analyzer': 'text-report'}` (because `"low"` is a substring of `"follow"`, `"workflow"`, and `"below"`).
   - Similarly, `b"Critical: -5"` returned `PASS` (`100`) because `\d+` failed to match `-5` while `re.search("critical", ...)` succeeded.
3. **Divergent Security Score Calculations:**
   - `report.py:119`: `score = max(100 - (critical * 10 + high * 5), 0)` -> `demo/trivy-vulnerable.json` scores **95/100** (verified in `final-report-fail.txt:6`).
   - `scripts/build_pipeline_result.py:10,126` & `app/artifact_analysis.py:13-18`: `weights = {critical: 20, high: 10, medium: 3, low: 1}` -> same `CVE-2021-33503` scores **90/100** (verified in `app/dashboard/data/latest.json:27`).
4. **Broken CI Stage 18 LocalStack Verification (`.github/workflows/ci.yml:215-221`):**
   - Stage 15 outputs `final-report.txt`. Stage 18 runs `python scripts/verify_localstack.py`, which defaults to `final-report-pass.txt` (untracked, absent in CI) and immediately returns exit code `1`. Furthermore, `docker compose up -d` does not wait for FastAPI/Nginx readiness before probing `http://127.0.0.1:8080/health`.
5. **Broken S3 Artifact Pagination & N+1 Calls (`app/aws_service.py:136-192`):**
   - `list_objects_v2(Prefix="uploads/", MaxKeys=20)` fetches the first 20 keys alphabetically by random UUID prefix (`uploads/<uuid>-<name>`), then sorts those 20 by `LastModified`. After 20 uploads, newly uploaded artifacts with lexicographically higher UUIDs vanish from the API response.
6. **Non-Deleting SQS Consumer (`app/aws_service.py:194-216`):**
   - `receive_message(..., VisibilityTimeout=1)` never deletes consumed messages and assumes every message body is valid nested JSON, causing queue bloat and repeated stale events.
7. **`pip-audit` Severity Distortion & Alias Double-Counting (`scripts/build_pipeline_result.py:72-114`):**
   - Standard `pip-audit --format json` omits a `severity` key, so `vulnerability.get("severity", "HIGH")` classifies every dependency advisory (even Low/Medium) as `HIGH`, triggering automatic gate failure.
   - `deduplicate()` keys solely on `(id, package)`. Because Trivy emits `CVE-*` IDs while `pip-audit` often emits `GHSA-*` or `PYSEC-*` IDs (putting `CVE-*` inside `aliases`), the same vulnerability is counted twice.
8. **GitHub Actions Outcome Mismatch (`.github/workflows/ci.yml:181-182`):**
   - Passes `${{ steps.tests.outcome }}` (`"success"`, `"failure"`, `"skipped"`, `"cancelled"`), while `scripts/build_pipeline_result.py` and `app/dashboard/data/latest.json` expect `"passed"`.

### 5.2 Disconnected Features, Dead Code & Documentation Drift
- **Disconnected Endpoints in UI:** `app/main.py` exposes `GET /api/artifacts`, `GET /api/notifications`, and `GET /users/{user_id}`, none of which are called by `app/dashboard/app.js`. Meanwhile `README.md:54-67` and `docs/ARCHITECTURE.md` still claim the dashboard analyzes the newest uploaded artifact and lists recent artifacts & SNS notifications.
- **Stub Endpoint in Production API:** `GET /users/{user_id}` (`app/main.py:67-70`) returns hardcoded `{"user_id": user_id, "name": "test_user"}`.
- **Static Portfolio Data Presented as Live Trend:** `app/dashboard/data/history.json` contains 5 manually authored runs (`41–45`), and `app/dashboard/data/latest.json` is a committed local run snapshot from commit `5fe4da1`.
- **Duplicated Requirements Files:** Root `requirements.txt` and `app/requirements.txt` are byte-for-byte identical copies.
- **Outdated Proof Metrics:** `proof/README.md:27` states `"Python validation: 7 tests passed"`, while the current suite has 12 tests.
- **Git Index Pollution:** 2,999 `.venv/` files, 2 `.pyc` files, and `tools/jenkins/jenkins.war` (95.49 MB) are tracked in Git.

---

## 6. Competitive & Product Maturity Assessment (Phase 7)

### 6.1 Benchmark Comparison Matrix

| Platform | Category | Benchmark Strength | SentinelCI Current Standing |
|---|---|---|---|
| **GitHub Actions** | Hosted CI/CD | Deep Git/PR integration, Checks API, OIDC, matrix builds, reusable workflows, SARIF tab | SentinelCI currently *runs on* GitHub Actions rather than competing with it; lacks own runner/webhook/Checks API. |
| **GitLab CI/CD** | Integrated DevSecOps | Single-app Git + CI + built-in SAST/DAST/SCA/Secrets/Container/IaC + MR security widgets + environments | SentinelCI shares the unified DevSecOps vision, but currently covers only 2 scanners (pip-audit + Trivy) for 1 repo. |
| **Jenkins** | Self-hosted CI/CD | Flexible Groovy pipelines, agent pools, plugin ecosystem | SentinelCI includes a demo `Jenkinsfile` and local WAR script, but lacks a hardened controller/agent architecture. |
| **CircleCI** | Managed CI/CD | Fast caching, parallelism, orbs, SSH debugging, resource classes | SentinelCI lacks caching, parallel fan-out, and resource classes. |
| **Buildkite** | Hybrid Runner CI/CD | Clean control-plane / self-hosted isolated agent split, dynamic pipelines | **Strongest architectural reference** for SentinelCI's target worker/control-plane separation. |
| **Tekton** | Cloud-Native CI | Kubernetes-native CRDs, pod-per-step isolation, Chains provenance | Relevant if SentinelCI adopts Kubernetes pod execution and Sigstore/Chains provenance. |
| **Argo CD** | GitOps CD | Declarative K8s reconciliation, drift detection, progressive rollouts | SentinelCI's deployment story (`docker compose` + broken Ansible) is far behind; GitOps is out of scope for v1. |
| **SonarQube** | Code Quality / SAST | Quality gates, coverage trends, static analysis, issue triage/waivers | SentinelCI's release gate concept resembles SonarQube's Quality Gate, but currently fails open and lacks SAST/triage. |
| **Snyk** | AppSec / SCA | Reachability, priority scoring, auto-fix PRs, license/dep graphs | SentinelCI's remediation is currently a 1-line template string; no dep graph or auto-fix PRs. |
| **Trivy** | Unified Security Scanner | Single binary for Container OS+Lib, FS/SCA, IaC, Secrets, SBOM, SARIF | SentinelCI already wraps Trivy (though underutilizing it—using only container library mode and running it 3x). |

### 6.2 Essential Capabilities Expected of a Modern Production CI/CD & DevSecOps Platform
1. **Reliable, isolated pipeline execution** (ephemeral containers/microVMs, timeouts, cancellation, log streaming, retries).
2. **First-class Git provider integration** (GitHub App webhooks, PR Check Runs, branch protection gating, safe fork-PR handling).
3. **Fail-closed, policy-driven DevSecOps gates** (SAST, SCA, container, IaC, secret scanning, SBOM, auditable time-bound waivers).
4. **Strong multi-tenant security** (AuthN/RBAC, encrypted secrets vault, zero cross-project data/cache leakage, log redaction).
5. **Persistent execution & security posture history** (database-backed runs, artifacts, findings triage, trends, audit trail).

### 6.3 What SentinelCI Already Implements Well
- **Evidence-First Trust Model:** Computing security scores and gate verdicts from raw scanner output rather than trusting claimed summaries is strong security engineering judgment.
- **Canonical Result Contract (`sentinelci-result.json`):** Decoupling raw scanner schemas from downstream consumers (gate, summary, dashboard, notifications) is clean and extensible.
- **Zero-Cloud-Credential Local Verification:** LocalStack S3 -> SNS -> SQS integration with automated verification scripts provides a reproducible local integration testbed.
- **Clean, Focused Visual UI:** The dashboard (`app/dashboard/`) communicates executive and engineering posture cleanly without framework bloat.
- **SARIF Integration:** Publishing container findings directly to GitHub Code Scanning / Security tab aligns with industry-standard workflows.

### 6.4 Realistic Differentiation Opportunities (Without Feature Bloat)
SentinelCI should **not** attempt to rebuild all of GitHub Actions + Argo CD + Snyk from scratch. Its highest-leverage differentiators are:
1. **Evidence-First, Tamper-Proof Release Gates:** Every release decision is backed by a cryptographically verifiable evidence bundle (normalized JSON + raw scanner outputs + SBOM + commit SHA) with fail-closed policy enforcement.
2. **Unified Security Normalization Across Tools:** One opinionated, deduplicated, alias-resolved security contract across Trivy (OS/lib/IaC/SBOM), Semgrep (SAST), and Gitleaks (Secrets)—eliminating alert fatigue and inconsistent scoring.
3. **Audit-Ready Evidence & Notification Pipelines:** First-class immutable evidence archiving (S3/object store + SHA-256 + event bus) and actionable notifications (Discord/Slack/GitHub Checks) out of the box.

### 6.5 Prioritization vs. Explicit Non-Goals for Initial Production Release (v1.0)
- **Prioritize for v1.0:**
  - Repository cleanup, fail-closed unified normalizer/gate, PostgreSQL persistence, Auth/RBAC, GitHub App + verified webhooks, isolated containerized worker pool (with strict sandboxing), encrypted secrets + log redaction, Trivy (OS+lib+IaC+SBOM) + Semgrep + Gitleaks, live authenticated dashboard with log/finding/waiver views, observability, and full security validation.
- **Defer / Non-Goals for v1.0:**
  - Multi-cloud Kubernetes GitOps controller (Argo CD replacement), Windows/macOS bare-metal build farms, custom IDE plugins, DAST/fuzzing suites, AI auto-patching PR bots, proprietary plugin marketplace, or supporting 5+ Git providers simultaneously (start with GitHub App + clean provider interface).

---

## 7. Summary of Strengths & Weaknesses

### Strengths
- Clear, cohesive engineering thesis ("evidence-backed release decisions").
- Working, passing baseline test suite (`12/12` pytest, `0` flake8 issues).
- Non-root application container (`USER appuser`) and clean separation of `main.py`, `aws_service.py`, `artifact_analysis.py`.
- Reproducible local LocalStack S3/SNS/SQS integration proof.
- Honest self-awareness in `docs/RECRUITER_GUIDE.md` regarding current portfolio limitations.

### Weaknesses
- **No actual CI/CD engine, worker isolation, database, or authentication layer yet**—massive gap between a single-repo demo and a multi-user platform.
- **Critical security flaws in existing code:** fail-open security gate, substring false-PASS bypass, GHA/Jenkins command injection, wildcard CORS, unauthenticated endpoints, unbounded uploads, hardcoded AWS credential fallbacks.
- **Severe Git hygiene bloat:** 2,999 tracked `.venv` files + 95.49 MB `jenkins.war` in Git.
- **Disconnected/broken pieces:** Ansible playbook broken out of the box, Terraform 100% mocked, CI Stage 18 broken, dashboard UI disconnected from `/api/artifacts` and `/api/notifications`, inconsistent scoring formulas (`report.py` vs `build_pipeline_result.py`).

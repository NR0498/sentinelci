# SentinelCI — Development Roadmap & Testing Strategy

**Roadmap Version:** 1.0  
**Based On Audit:** `docs/PROJECT_AUDIT.md`, `docs/PRODUCTION_GAP_ANALYSIS.md`, `docs/SECURITY_THREAT_MODEL.md`  
**Stack Policy:** Preserves SentinelCI's existing **Python 3.11+ / FastAPI / evidence-contract** foundation and evolves incrementally—avoiding unnecessary microservices or premature enterprise bloat.

---

## 1. Milestone Dependency Graph

```mermaid
flowchart TD
    M0["Milestone 0<br/>Repo Stabilization & Foundations"]
    M1["Milestone 1<br/>Core Domain, DB & Auth-Ready API"]
    M2["Milestone 2<br/>CI/CD Orchestration Engine"]
    M3["Milestone 3<br/>GitHub App & Webhook Automation"]
    M4["Milestone 4<br/>DevSecOps Scanners & Policy Gate"]
    M5["Milestone 5<br/>Isolated Execution Plane & Scaling"]
    M6["Milestone 6<br/>AuthN, RBAC, Secrets & Hardening"]
    M7["Milestone 7<br/>Frontend & Developer Experience"]
    M8["Milestone 8<br/>Observability, Perf & Reliability"]
    M9["Milestone 9<br/>QA, Security & Load Validation"]
    M10["Milestone 10<br/>Production Infra & Launch"]

    M0 --> M1
    M0 --> M4
    M1 --> M6
    M1 --> M2
    M6 --> M3
    M2 --> M3
    M2 --> M5
    M4 --> M5
    M6 --> M5
    M3 --> M7
    M4 --> M7
    M6 --> M7
    M5 --> M8
    M7 --> M8
    M8 --> M9
    M9 --> M10
```

> **Sequencing Principle:** Security fundamentals (Milestone 0 immediate bug fixes + Milestone 1 DB + Milestone 6 Auth/Secrets + Milestone 5 Sandbox Isolation) are strictly gated **before** executing any real user workloads.

---

## 2. Sequential Milestones & Development Objectives (Phase 5)

---

### Milestone 0: Repository Stabilization & Architectural Foundations
*Goal: Eliminate Git bloat, fix verified critical bugs in existing code, unify scoring/gating into one fail-closed core library, and harden the existing CI pipeline.*

#### `OBJ-001` — Purge Tracked Binaries & Virtualenv Bloat from Git
- **Problem:** 2,999 files under `.venv/`, 2 `.pyc` files under `app/__pycache__/`, and `tools/jenkins/jenkins.war` (95.49 MB) are tracked in Git (`114.27 MiB` repo size), plus `requirements.txt` is duplicated at root and `app/`.
- **Why It Matters:** Bloats clones, nears GitHub's 100 MB hard file limit, ships stale third-party binaries in version control, and creates drift between duplicated dependency files.
- **Current Status:** `BROKEN` (tracked in index despite `.gitignore`).
- **Exact Implementation Requirements:**
  1. Remove `.venv/`, `app/__pycache__/`, and `tools/jenkins/jenkins.war` from Git index (`git rm -r --cached`) and rewrite/clean history or document clean mirror prune before public release.
  2. Add `tools/jenkins/jenkins.war` and `app/__pycache__/` explicitly to `.gitignore`.
  3. Consolidate into `requirements/base.txt` (runtime only) and `requirements/dev.txt` (pytest, pytest-cov, flake8, pip-audit) with exact pinned versions and SHA-256 hashes (e.g., via `pip-compile --generate-hashes` or `uv lock`).
  4. Add SHA-256 checksum verification to `scripts/install-tools.ps1` and merge `codex/localstack-dashboard-proof` cleanly to `main` after fixes.
- **Relevant Files:** `.gitignore`, `requirements.txt`, `app/requirements.txt`, `scripts/install-tools.ps1`, `.dockerignore`.
- **Dependencies:** None.
- **Priority:** Critical | **Complexity:** S
- **Definition of Done:** `git ls-files .venv tools/jenkins/jenkins.war app/__pycache__` returns empty; runtime Docker image contains zero dev/test packages (`pytest`, `flake8`) and zero test files; single source of truth for dependencies with hash lock.
- **Testing & Verification:** Verify `docker run --rm sentinelci-app:latest python -c "import pytest"` raises `ModuleNotFoundError`; verify fresh `git clone` size `< 15 MB`.

#### `OBJ-002` — Unify Security Scoring & Fix Fail-Open Gate Defect
- **Problem:** `scripts/build_pipeline_result.py` fails open (`status="passed"`, `score=100`, `gate.passed=True`) when scan files are missing or `tests_status`/`lint_status` are `"failure"`. `report.py` uses a divergent `10/5` score formula (`95/100`) vs `20/10/3/1` (`90/100`). `pip-audit` findings default to `HIGH` and double-count CVE/GHSA/PYSEC aliases with Trivy.
- **Why It Matters:** A fail-open security gate completely invalidates SentinelCI's core value proposition ("trusted evidence-backed release decisions").
- **Current Status:** `BROKEN`.
- **Exact Implementation Requirements:**
  1. Create a shared package `sentinelci_core/` (e.g., `sentinelci_core/normalizer.py`, `sentinelci_core/scoring.py`, `sentinelci_core/gate.py`) used by `scripts/build_pipeline_result.py`, `report.py`, and `app/artifact_analysis.py`.
  2. Enforce **fail-closed** gate evaluation: gate MUST fail if any required scanner output (`trivy`, `pip-audit`) is missing/unparseable OR if `lint_status != "passed"` (normalize GHA `"success"` -> `"passed"`) OR `tests_status != "passed"` OR any finding exceeds severity threshold.
  3. Unify deduplication across `CVE`, `GHSA`, and `PYSEC` aliases (canonicalizing to `CVE-*` when present in `aliases`).
  4. Enrich `pip-audit` findings with real CVSS severity (via OSV metadata or Trivy cross-reference) instead of blindly defaulting to `HIGH`; mark unmapped advisories explicitly as `unknown` with configurable policy treatment.
  5. Refactor `report.py` to call `sentinelci_core` so every tool produces identical scores for identical inputs.
- **Relevant Files:** New `sentinelci_core/`, `scripts/build_pipeline_result.py`, `report.py`, `app/artifact_analysis.py`.
- **Dependencies:** None.
- **Priority:** Critical | **Complexity:** M
- **Definition of Done:** Identical Trivy input yields identical score across `report.py`, `build_pipeline_result.py`, and `artifact_analysis.py`; missing scan file or failed test/lint produces `gate.passed == False` and non-zero CLI exit code; overlapping CVE + GHSA alias deduplicates to 1 finding.
- **Testing & Verification:** Unit test matrix covering missing files, corrupt JSON, failed lint/tests, GHA `"success"`/`"failure"` normalization, alias deduplication, and score parity across all 3 entrypoints.

#### `OBJ-003` — Fix Artifact Analyzer Substring Bypass & Input Hardening
- **Problem:** `app/artifact_analysis.py:86-94` returns `PASS (100)` for arbitrary text containing `"follow"`, `"workflow"`, or `"below"` (unbounded `re.search("low", ...)`) or negative numbers (`"Critical: -5"`).
- **Why It Matters:** Allows trivial bypass of uploaded report validation, undermining evidence integrity.
- **Current Status:** `BROKEN`.
- **Exact Implementation Requirements:**
  1. Require explicit structured numeric count matches (anchored regexes with word boundaries `\b`) for at least one severity field before classifying a text file as `"text-report"`.
  2. Reject negative values or malformed numeric tokens (`REVIEW` with `score: None`).
  3. Sanitize uploaded filenames against both POSIX `/` and Windows `\` path separators (`re.sub(r"[^a-zA-Z0-9._-]", "_", ...)`).
  4. Validate JSON schemas strictly for `sentinelci-json` and `trivy-json` payloads.
- **Relevant Files:** `app/artifact_analysis.py`, `app/aws_service.py`, `app/test_main.py`.
- **Dependencies:** `OBJ-002`.
- **Priority:** Critical | **Complexity:** S
- **Definition of Done:** Uploading `"Please follow the workflow below"`, `"Critical: -5"`, empty files, or disguised binaries returns `status="REVIEW"`, `score=None`.
- **Testing & Verification:** Add 15+ adversarial unit test cases covering substring words, negative/overflow integers, malformed JSON, null bytes, and Windows/POSIX path traversal filenames.

#### `OBJ-004` — Remediate CI/CD Command Injection, Pin Dependencies & Fix Stage 18
- **Problem:** `.github/workflows/ci.yml:45-47` has GHA expression injection via `${{ github.event.inputs.image_tag }}`; `Jenkinsfile` has shell injection via `params.IMAGE_TAG`; Trivy runs 3x redundantly and skips OS packages (`vuln-type: library`); Stage 18 runs `verify_localstack.py` expecting nonexistent `final-report-pass.txt`; actions and base images are tag-pinned instead of SHA/digest-pinned.
- **Why It Matters:** Eliminates live RCE in SentinelCI's own CI pipeline, cuts Trivy scan time by ~66%, restores OS CVE visibility, and fixes broken CI auto-deploy verification.
- **Current Status:** `BROKEN`.
- **Exact Implementation Requirements:**
  1. Pass all `github.event.inputs.*` via step `env:` variables and validate `IMAGE_TAG` against `^[a-zA-Z0-9._-]{1,64}$` in both `ci.yml` and `Jenkinsfile`.
  2. Pin every GitHub Action (`actions/checkout`, `setup-python`, `trivy-action`, `upload-sarif`, `upload-artifact`) to full 40-char commit SHAs with version comments.
  3. Pin `Dockerfile`, `Dockerfile.proxy`, and `tools/ansible/Dockerfile` base images by `@sha256:` digest; convert `Dockerfile` to a multi-stage build with a `HEALTHCHECK`.
  4. Run Trivy **once** (`--format json --vuln-type os,library`) and convert/render SARIF and table views from that scan (or single invocation with Trivy convert), reporting unfixed CVEs separately.
  5. Fix Stage 18 to pass `final-report.txt` (or `sentinelci-result.json`) to `scripts/verify_localstack.py`, add readiness healthcheck waits for `app` and `proxy`, and run `docker compose down -v` in cleanup.
  6. Synchronize `Jenkinsfile` with `ci.yml` (or formally deprecate `Jenkinsfile` if GHA + SentinelCI native runner are the supported paths).
- **Relevant Files:** `.github/workflows/ci.yml`, `Jenkinsfile`, `Dockerfile`, `Dockerfile.proxy`, `docker-compose.demo.yml`, `scripts/verify_localstack.py`.
- **Dependencies:** `OBJ-001`, `OBJ-002`.
- **Priority:** Critical | **Complexity:** M
- **Definition of Done:** Actionlint/scorecard reports 0 script injection or unpinned action warnings; GHA `safe` run with `auto_deploy=true` passes all stages including Stage 18; `vulnerable` run fails cleanly at Stage 20; OS CVEs appear in Trivy output.
- **Testing & Verification:** Run `actionlint` on `ci.yml`; execute both `safe` (`auto_deploy=true`) and `vulnerable` workflows end-to-end and verify artifacts + gate exit codes.

---

### Milestone 1: Core Product Functionality, Database & Domain API
*Goal: Replace static JSON and LocalStack-only stubs with a real PostgreSQL relational schema, clean service architecture, and full CRUD APIs for organizations, projects, runs, findings, and artifacts.*

#### `OBJ-005` — Design & Implement PostgreSQL Database Schema & Migrations
- **Problem:** No database exists anywhere in SentinelCI; history and latest results are static git files.
- **Why It Matters:** Multi-project runs, vulnerability triage, waivers, audit trails, and RBAC cannot exist without ACID persistence.
- **Current Status:** `MISSING`.
- **Exact Implementation Requirements:**
  1. Add PostgreSQL 16 service to local compose (`docker-compose.yml`), SQLAlchemy 2.0 (async via `asyncpg`) + Alembic migrations.
  2. Define normalized tables with UUID primary keys, foreign keys, indexes, and timestamps: `organizations`, `users`, `memberships`, `git_installations`, `projects`, `environments`, `pipeline_configs`, `pipeline_runs`, `pipeline_jobs`, `pipeline_steps`, `security_policies`, `security_findings`, `finding_waivers`, `artifacts`, `secrets`, `webhook_deliveries`, `audit_logs`.
  3. Add Alembic migration CI check (upgrade + downgrade round-trip on clean DB).
- **Relevant Files:** New `app/db/session.py`, `app/db/models.py`, `alembic/`, `docker-compose.yml`.
- **Dependencies:** `OBJ-001`.
- **Priority:** Critical | **Complexity:** L
- **Definition of Done:** `alembic upgrade head` and `alembic downgrade base` succeed cleanly against Postgres 16; all foreign keys, unique constraints, and composite tenant indexes are verified.
- **Testing & Verification:** Integration test suite spinning up ephemeral Postgres (Testcontainers/Docker) verifying schema migrations, cascading rules, and unique constraint enforcement.

#### `OBJ-006` — Replace Stub Routes with Core Project, Run & Finding APIs
- **Problem:** `app/main.py` only has `/users/{user_id}` (stub), `/api/aws/status`, and unindexed artifact/notification endpoints.
- **Why It Matters:** Forms the core control-plane contract for UI, CLI, webhooks, and workers.
- **Current Status:** `MISSING` / `MOCKED`.
- **Exact Implementation Requirements:**
  1. Remove hardcoded `GET /users/{user_id}` stub; structure FastAPI routers under `app/api/v1/` (`projects.py`, `runs.py`, `findings.py`, `artifacts.py`, `policies.py`, `health.py`) with strict Pydantic v2 request/response models.
  2. Implement cursor/offset paginated CRUD endpoints:
     - `POST/GET/PATCH/DELETE /api/v1/projects`
     - `POST/GET /api/v1/projects/{id}/runs`, `GET /api/v1/runs/{id}`, `POST /api/v1/runs/{id}/cancel`, `POST /api/v1/runs/{id}/retry`
     - `GET /api/v1/projects/{id}/findings`, `POST /api/v1/findings/{id}/waivers` (mandatory reason + `expires_at`)
     - `GET /api/v1/projects/{id}/trends` (real aggregated score & coverage history from DB)
  3. Separate `/healthz` (process liveness) and `/readyz` (verifies Postgres, Redis, Object Storage connectivity without leaking raw credentials/stack traces).
- **Relevant Files:** `app/main.py`, new `app/api/v1/`, `app/schemas/`, `app/services/`.
- **Dependencies:** `OBJ-005`.
- **Priority:** Critical | **Complexity:** L
- **Definition of Done:** Full OpenAPI v3 spec generated cleanly; all CRUD + pagination + error responses (400/404/409/422) verified against live PostgreSQL.
- **Testing & Verification:** FastAPI `AsyncClient` integration tests covering every endpoint, pagination boundary, invalid payload, and DB transaction rollback.

#### `OBJ-007` — Harden Object Storage & Event Processing (`AwsArtifactService` Refactor)
- **Problem:** `app/aws_service.py` recreates boto3 clients per request, reads entire uploads into RAM, runs N+1 `head_object` calls, breaks sorting beyond 20 objects, never deletes SQS messages, and silently falls back to hardcoded `test` credentials.
- **Why It Matters:** Prevents OOM DoS, fixes data loss/pagination bugs, eliminates N+1 latency, and prepares the storage layer for real S3/MinIO/R2 in production.
- **Current Status:** `BROKEN` / `PARTIAL`.
- **Exact Implementation Requirements:**
  1. Fail fast at startup if `ENV != "local"` and credentials/bucket are missing (remove hardcoded `"test"` defaults in non-local mode; support IAM Roles/IRSA).
  2. Reuse singleton `boto3` clients with connection pooling and retry config.
  3. Stream uploaded files in chunks while enforcing `MAX_ARTIFACT_UPLOAD_BYTES` (default 10 MB, returning `413 Payload Too Large`) and computing SHA-256 digest during streaming.
  4. Store artifact metadata (`sha256`, `size`, `s3_key`, `analysis_json`, `project_id`, `run_id`) in PostgreSQL; issue short-lived presigned download URLs instead of N+1 `head_object` scans.
  5. Refactor SQS event consumer to acknowledge (`delete_message`) only after durable processing, route poison/malformed messages to a Dead-Letter Queue (DLQ), and handle `JSONDecodeError` safely.
- **Relevant Files:** `app/aws_service.py` -> `app/services/storage_service.py`, `localstack/init-aws.sh`.
- **Dependencies:** `OBJ-003`, `OBJ-005`.
- **Priority:** High | **Complexity:** M
- **Definition of Done:** Uploading >10 MB returns `413`; listing 50+ artifacts returns exact chronological pagination in 1 DB query (0 `head_object` calls); SQS messages are acknowledged and malformed messages route to DLQ.
- **Testing & Verification:** Integration tests against real LocalStack + Postgres verifying 50-artifact pagination, 11 MB rejection, SHA-256 verification, and SQS DLQ routing.

---

### Milestone 2: CI/CD Engine Reliability & Pipeline Orchestration
*Goal: Build SentinelCI's actual pipeline configuration parser, DAG scheduler, durable job queue, and crash-recoverable execution state machine.*

#### `OBJ-008` — Declarative Pipeline Configuration Spec (`.sentinelci.yml`) & Validator
- **Problem:** SentinelCI has no native pipeline definition format; workflows are locked to GitHub Actions YAML.
- **Why It Matters:** Allows any connected repository to declare build, test, security, and deploy steps portably.
- **Current Status:** `MISSING`.
- **Exact Implementation Requirements:**
  1. Define versioned YAML schema (`version: 1`) supporting `triggers`, `jobs`, `needs` (DAG dependencies), `image`, `steps`, `timeout_minutes`, `retries`, `artifacts`, `security` (mandatory/non-skippable policy hooks), and `environment`.
  2. Implement strict Pydantic + JSON Schema validator with clear line-referenced error messages and cycle detection on `needs`.
  3. Enforce platform guardrails (max job count, max timeout, disallowed privileged options).
- **Relevant Files:** New `sentinelci_core/pipeline_spec.py`, `schemas/pipeline-v1.schema.json`.
- **Dependencies:** `OBJ-002`.
- **Priority:** Critical | **Complexity:** M
- **Definition of Done:** Valid `.sentinelci.yml` files parse into a deterministic DAG; cyclic dependencies, unknown keys, excessive timeouts, or attempts to disable org-mandated security gates are rejected with actionable errors.
- **Testing & Verification:** Unit tests covering valid DAGs, diamond dependencies, cycle detection, schema violation rejection, and org-policy override protection.

#### `OBJ-009` — Durable Job Queue, DAG Orchestrator & State Machine
- **Problem:** No internal scheduler, job queue, or pipeline state machine exists.
- **Why It Matters:** Reliable CI/CD requires deterministic state transitions (`queued -> running -> passed|failed|cancelled|timed_out`), dependency ordering, and recovery from crashed workers.
- **Current Status:** `MISSING`.
- **Exact Implementation Requirements:**
  1. Add Redis (Streams / consumer groups) or Postgres `SKIP LOCKED` + Redis pub/sub for job dispatch and live log fan-out.
  2. Implement orchestrator service managing state machine transitions transactionally in PostgreSQL:
     - Schedules root jobs immediately; schedules downstream jobs only when all `needs` reach `passed`.
     - Enforces per-organization and per-project concurrency limits.
     - Assigns time-bounded worker leases (`lease_expires_at`) refreshed by worker heartbeats (every 15s).
  3. Implement lease reaper loop: expired leases automatically mark crashed attempts and requeue up to `max_retries` (idempotently) or transition job to `failed`.
  4. Implement cooperative + forceful job cancellation (`POST /api/v1/runs/{id}/cancel`).
- **Relevant Files:** New `app/orchestrator/scheduler.py`, `app/orchestrator/state_machine.py`, `app/orchestrator/reaper.py`.
- **Dependencies:** `OBJ-005`, `OBJ-008`.
- **Priority:** Critical | **Complexity:** XL
- **Definition of Done:** Diamond DAG (`A -> [B, C] -> D`) executes `B` and `C` in parallel and starts `D` only after both pass; killing a worker mid-job triggers lease expiry and automatic recovery within 60s; cancelling a run stops active jobs and skips pending dependents.
- **Testing & Verification:** Integration tests simulating parallel DAG execution, worker crash/lease expiry, duplicate status callbacks (idempotency), and mid-flight cancellation.

#### `OBJ-010` — Real-Time Log Ingestion, Storage & Artifact Capture
- **Problem:** No log capture or artifact persistence from SentinelCI-managed jobs exists.
- **Why It Matters:** Developers need immediate visibility into failing tests, build errors, and archived build outputs.
- **Current Status:** `MISSING`.
- **Exact Implementation Requirements:**
  1. Implement chunked log upload API (`POST /api/v1/worker/steps/{id}/logs`) storing ordered log chunks with timestamps in Redis Streams (live tail) and flushing immutable gzipped log files to S3 on step completion.
  2. Expose Server-Sent Events (`GET /api/v1/runs/{id}/logs/stream`) for real-time browser tailing and S3-backed download for completed runs.
  3. Enforce per-step log size cap (e.g., 50 MB) with graceful truncation notice.
- **Relevant Files:** New `app/api/v1/logs.py`, `app/services/log_service.py`.
- **Dependencies:** `OBJ-007`, `OBJ-009`.
- **Priority:** High | **Complexity:** M
- **Definition of Done:** Running job streams live log lines to connected SSE clients within <1s latency; completed step logs persist compressed in S3 and remain readable after Redis flush.
- **Testing & Verification:** Integration test streaming 10,000 log lines while verifying order, SSE delivery, S3 persistence, and 50 MB cap handling.

#### `OBJ-011` — Scoped Build & Dependency Caching + Environment Promotion
- **Problem:** Zero pipeline caching and zero environment/deployment approval workflows exist.
- **Why It Matters:** Cuts build times dramatically while preventing unapproved or failing builds from reaching production environments.
- **Current Status:** `MISSING`.
- **Exact Implementation Requirements:**
  1. Implement tenant- and project-scoped cache API (content-addressed key `(org_id, project_id, trust_scope, cache_key)` stored in S3 with LRU/TTL eviction). Fork PRs get read-only access to default-branch cache and write to isolated fork scope (preventing cache poisoning).
  2. Implement `environments` (`dev`, `staging`, `production`) with branch restriction rules and optional manual approver list (`POST /api/v1/runs/{id}/approve`) before deployment jobs execute.
- **Relevant Files:** New `app/services/cache_service.py`, `app/api/v1/environments.py`.
- **Dependencies:** `OBJ-007`, `OBJ-009`.
- **Priority:** Medium | **Complexity:** M
- **Definition of Done:** Warm build reuses cached dependencies across runs of the same project; fork PR cannot overwrite main-branch cache; production deployment job stays `awaiting_approval` until an authorized maintainer approves.
- **Testing & Verification:** Integration tests for cache hit/miss, cross-project cache isolation, fork cache write isolation, and unauthorized approval rejection (`403`).

---

### Milestone 3: Git Provider Integrations & Automation
*Goal: Replace hardcoded unauthenticated GitHub fetches with a production GitHub App, HMAC-verified webhooks, and Check Runs feedback.*

#### `OBJ-012` — Git Provider Abstraction & GitHub App Integration
- **Problem:** `NR0498/sentinelci` is hardcoded and fetched unauthenticated from browser JS (60 req/hr limit); private repos cannot be connected.
- **Why It Matters:** Automated CI/CD requires secure, rate-limit-resilient repository access and installation management.
- **Current Status:** `PARTIAL` (unauthenticated read-only fetch only).
- **Exact Implementation Requirements:**
  1. Create a provider interface `app/integrations/git/base.py` and primary implementation `app/integrations/git/github.py`.
  2. Authenticate as a GitHub App (RS256 JWT signed with KMS-stored private key -> short-lived installation access tokens cached until expiry).
  3. Implement repository discovery & connection endpoints (`GET /api/v1/integrations/github/installations`, `POST /api/v1/projects/import`).
  4. Mint minimal-scope, short-lived clone tokens per job (read-only `contents:read`) rather than storing long-lived PATs.
- **Relevant Files:** New `app/integrations/git/`, `app/api/v1/integrations.py`.
- **Dependencies:** `OBJ-005`, `OBJ-023` (or KMS key config).
- **Priority:** Critical | **Complexity:** L
- **Definition of Done:** User installs GitHub App on a test org, lists accessible repos in SentinelCI API, connects a private repo, and SentinelCI mints a scoped installation token with zero hardcoded repo names.
- **Testing & Verification:** Mocked GitHub API contract tests + live integration test against a private sandbox GitHub repository.

#### `OBJ-013` — Signed Inbound Git Webhook Receiver & Trigger Engine
- **Problem:** No inbound webhook endpoint exists; SentinelCI cannot trigger runs on commits or PRs.
- **Why It Matters:** Commits and Pull Requests are the primary trigger loop of CI/CD.
- **Current Status:** `MISSING`.
- **Exact Implementation Requirements:**
  1. Implement `POST /api/v1/webhooks/github` verifying `X-Hub-Signature-256` with constant-time `hmac.compare_digest` over raw request bytes (`401` on invalid/missing signature).
  2. Record `X-GitHub-Delivery` UUID in `webhook_deliveries` (unique index) to guarantee idempotent handling and replay resistance.
  3. Handle `push`, `pull_request` (`opened`, `synchronize`, `reopened`), and `installation` events asynchronously (return `202 Accepted` within 500ms, process via background worker).
  4. Detect fork PRs (`head.repo.full_name != base.repo.full_name`) and mark run `trust_level = "untrusted_fork"` (blocks secret injection).
- **Relevant Files:** New `app/api/v1/webhooks.py`, `app/services/webhook_service.py`.
- **Dependencies:** `OBJ-009`, `OBJ-012`.
- **Priority:** Critical | **Complexity:** M
- **Definition of Done:** Valid `push` and `pull_request` webhooks trigger pipeline runs; invalid signature returns `401`; duplicate delivery ID returns `200` without spawning duplicate runs; fork PRs are flagged `untrusted_fork`.
- **Testing & Verification:** Automated webhook test suite sending signed, tampered, missing-signature, replayed, and fork-PR payloads.

#### `OBJ-014` — GitHub Checks API, PR Security Comments & Multi-Channel Notifications
- **Problem:** Pipeline results do not report back to GitHub Pull Requests as Check Runs; `scripts/discord_notify.py` lacks retries and SSRF validation.
- **Why It Matters:** Developers need pass/fail gate status directly inside Pull Request merge checks to prevent merging vulnerable code.
- **Current Status:** `PARTIAL` (Discord script exists; Checks API missing).
- **Exact Implementation Requirements:**
  1. Publish GitHub Check Runs (`queued`, `in_progress`, `completed` with `success`/`failure`) including normalized security summary, score, coverage, and inline annotations for SAST/SCA findings.
  2. Post/update one idempotent PR comment summarizing security gate verdict and remediation table.
  3. Refactor `scripts/discord_notify.py` into `app/services/notification_service.py` with pluggable adapters (Discord, Slack, generic signed webhook), exponential backoff retries (3 attempts on 429/5xx), and strict HTTPS + anti-SSRF IP validation.
- **Relevant Files:** `app/integrations/git/github.py`, `app/services/notification_service.py`, `scripts/discord_notify.py`.
- **Dependencies:** `OBJ-012`, `OBJ-013`.
- **Priority:** High | **Complexity:** M
- **Definition of Done:** Opening a PR with a vulnerable dependency creates a failing GitHub Check Run and updates a single PR summary comment; Discord/Slack delivery retries on 429 and rejects private-IP webhook URLs.
- **Testing & Verification:** Contract tests for Checks API payloads, retry backoff tests with mock 429/500 responses, and SSRF rejection tests (`127.0.0.1`, `169.254.169.254`, `10.0.0.1`).

---

### Milestone 4: DevSecOps & Security Scanning Capabilities
*Goal: Transform SentinelCI from a 2-tool Python demo into a rigorous, multi-layer, fail-closed DevSecOps engine covering SAST, SCA, Secrets, Container OS+Lib, IaC, SBOM, and Signing.*

#### `OBJ-015` — Unified Multi-Scanner Suite (SAST, Secrets, IaC, Container OS+Lib, Multi-Lang SCA)
- **Problem:** Only Python `pip-audit` and Trivy container `library` scanning exist; SAST, secret detection, IaC scanning, OS CVEs, and non-Python SCA are completely missing.
- **Why It Matters:** Real repositories contain code vulnerabilities, hardcoded credentials, insecure Dockerfiles/Terraform, and OS library CVEs that currently pass undetected.
- **Current Status:** `PARTIAL` (2 of 6 scanner categories).
- **Exact Implementation Requirements:**
  1. Integrate standardized, pinned scanner drivers inside the execution plane:
     - **SAST:** Semgrep (CE rulesets, SARIF output)
     - **Secrets:** Gitleaks (JSON/SARIF output on repo & commit diff)
     - **Container & FS SCA:** Trivy (`os,library`, single JSON scan -> converted to SARIF, plus unfixed CVE reporting)
     - **IaC:** Trivy Config (`trivy config` for Dockerfile, Terraform, K8s, Compose)
     - **Python/Node/Go SCA:** Trivy FS / `pip-audit` normalized via shared schema
  2. Extend `sentinelci_core/normalizer.py` to ingest SARIF 2.1.0 + Trivy + Gitleaks into one unified `schema_version: 2` contract with canonical `category` (`sast`, `sca`, `container`, `secrets`, `iac`), `file_path`, `line`, `cwe`, `cve`, `aliases`, `cvss_score`, `fixed_version`, and `fingerprint` (stable hash for cross-run tracking).
- **Relevant Files:** `sentinelci_core/normalizer.py`, new `worker/scanners/` drivers.
- **Dependencies:** `OBJ-002`.
- **Priority:** Critical | **Complexity:** L
- **Definition of Done:** Scanning a multi-vuln benchmark repo produces normalized findings across all 5 categories (`sast`, `sca`, `container`, `secrets`, `iac`) with stable fingerprints, zero duplicate CVE/GHSA counts, and valid combined SARIF 2.1.0 output.
- **Testing & Verification:** Benchmark repository with seeded vulnerabilities (SQLi, hardcoded AWS key, `USER root` Dockerfile, vulnerable `urllib3`, vulnerable Debian pkg) -> 100% expected detection rate, 0 false-negative misses.

#### `OBJ-016` — Configurable Policy-as-Code Gate & Auditable Time-Bound Waivers
- **Problem:** Gate logic is hardcoded (`critical > 0 or high > 0`); no way to set coverage minimums, secret-zero-tolerance, or audited temporary risk acceptance.
- **Why It Matters:** Real engineering teams need strict defaults with an auditable, expiring waiver workflow—otherwise developers bypass the platform entirely.
- **Current Status:** `BROKEN` / `PARTIAL`.
- **Exact Implementation Requirements:**
  1. Implement `security_policies` model supporting: max allowed findings per severity (`critical: 0, high: 0, medium: unlimited`), zero-tolerance for verified secrets (`secrets: 0`), minimum test coverage floor, mandatory scanner checklist (fail-closed if any mandatory scanner did not complete), and unfixed CVE policy (`warn` vs `block`).
  2. Implement `finding_waivers` workflow: only users with `security_admin` or `maintainer` role can waive a finding by `fingerprint`, requiring a written justification and mandatory `expires_at` (max 90 days), recorded in `audit_logs`.
  3. Expired waivers automatically resume blocking on the next pipeline run.
- **Relevant Files:** `sentinelci_core/gate.py`, `app/api/v1/policies.py`, `app/api/v1/findings.py`.
- **Dependencies:** `OBJ-005`, `OBJ-015`.
- **Priority:** High | **Complexity:** M
- **Definition of Done:** Active waiver allows build to pass while clearly marking finding as `WAIVED (expires YYYY-MM-DD)`; once `expires_at` passes, next run automatically blocks; missing mandatory scanner always blocks regardless of waivers.
- **Testing & Verification:** Unit + integration tests covering active waiver, expired waiver, unauthorized waiver attempt (`403`), coverage floor violation, and missing scanner fail-closed check.

#### `OBJ-017` — SBOM Generation, Artifact Checksums & Image Signing (Supply-Chain Integrity)
- **Problem:** Zero SBOMs, zero SHA-256 artifact verification, and zero container image signing exist.
- **Why It Matters:** Supply-chain compliance and tamper-evident releases require knowing exactly what is inside every built artifact and proving it was built by an unaltered pipeline.
- **Current Status:** `MISSING`.
- **Exact Implementation Requirements:**
  1. Generate CycloneDX JSON SBOM (`trivy image --format cyclonedx` / `syft`) for every built container image and attach it to the run's evidence bundle in S3.
  2. Compute and persist SHA-256 digests for all uploaded artifacts and verify digests on retrieval/promotion.
  3. Sign built container images and SBOM attestations via Cosign (keyless OIDC or KMS-backed signing key) and verify signatures prior to deployment stages.
- **Relevant Files:** `worker/scanners/sbom.py`, `app/services/storage_service.py`, `.github/workflows/ci.yml`.
- **Dependencies:** `OBJ-007`, `OBJ-015`.
- **Priority:** High | **Complexity:** M
- **Definition of Done:** Every image build archives a schema-valid CycloneDX SBOM linked to the image `@sha256` digest and a verifiable Cosign signature; tampered image fails pre-deploy verification.
- **Testing & Verification:** Validate generated SBOM with `cyclonedx-cli validate`; test Cosign verify succeeds on authentic image and fails on modified tag/digest.

---

### Milestone 5: Execution Infrastructure, Isolation & Scalability
*Goal: Build a zero-trust, ephemeral, horizontally scalable worker execution plane that can safely run untrusted user code.*

#### `OBJ-018` — Pull-Only Stateless Worker Agent & Control-Plane Protocol
- **Problem:** No SentinelCI worker daemon exists; jobs cannot execute outside GitHub Actions or unsafe local host Jenkins.
- **Why It Matters:** Decoupling the control plane from pull-only workers enables horizontal scaling, zero inbound attack surface on workers, and clean isolation.
- **Current Status:** `MISSING`.
- **Exact Implementation Requirements:**
  1. Implement worker daemon (`worker/agent.py`) that authenticates to the control plane over TLS 1.3 using mTLS client certs or short-lived signed worker tokens.
  2. Worker pulls leased jobs, sends periodic heartbeats, executes steps in isolated sandboxes, streams scrubbed logs, uploads evidence bundles/artifacts with SHA-256 hashes, and reports terminal step status.
  3. Implement graceful `SIGTERM` draining (finish current job or cleanly release lease before exit).
- **Relevant Files:** New `worker/agent.py`, `worker/client.py`, `app/api/v1/worker.py`.
- **Dependencies:** `OBJ-009`, `OBJ-010`, `OBJ-024`.
- **Priority:** Critical | **Complexity:** XL
- **Definition of Done:** 3 concurrent worker instances pull and execute queued jobs over mTLS, report heartbeats/logs/artifacts, and drain gracefully on `SIGTERM` without orphaned jobs.
- **Testing & Verification:** Integration test running 20 jobs across 3 workers while sending `SIGTERM` to 1 worker mid-execution; assert 100% clean completion or lease handoff.

#### `OBJ-019` — Ephemeral Sandboxed Job Execution (MicroVM / gVisor + Rootless Builds)
- **Problem:** Executing untrusted repository code without strong sandboxing risks host takeover and cross-tenant compromise.
- **Why It Matters:** This is the #1 non-negotiable security boundary of any multi-user CI/CD platform.
- **Current Status:** `MISSING`.
- **Exact Implementation Requirements:**
  1. Implement sandbox driver (`worker/sandbox/`) executing every job inside a fresh ephemeral **gVisor (`runsc`)** or **Kata/Firecracker microVM** runtime—destroyed immediately on job completion.
  2. Enforce container hardening: non-root UID, `cap_drop=["ALL"]`, `no-new-privileges`, read-only rootfs with size-bounded tmpfs/workspace volume, custom seccomp profile, **zero `/var/run/docker.sock` mount**.
  3. Enforce strict per-job cgroup limits: CPU cores, RAM (e.g., 2 GB default), PID limit (e.g., 256 to defeat fork bombs), ephemeral disk quota (e.g., 5 GB), and hard wall-clock timeout.
  4. Use rootless BuildKit or Kaniko inside the sandbox for user `docker build` steps.
  5. Route all sandbox network traffic through an egress-filtering proxy/NetworkPolicy blocking RFC1918 control-plane/DB networks, loopback, and cloud metadata (`169.254.169.254`).
- **Relevant Files:** New `worker/sandbox/`, `infra/egress-proxy/`, `infra/k8s/network-policies.yaml`.
- **Dependencies:** `OBJ-018`.
- **Priority:** Critical | **Complexity:** XL
- **Definition of Done:** Adversarial escape suite (metadata SSRF, DB port probe, fork bomb, memory bomb, privilege escalation, rootfs write) is 100% contained and terminated without affecting host or concurrent jobs.
- **Testing & Verification:** Execute automated sandbox escape & resource exhaustion test suite against live isolated worker runtime.

#### `OBJ-020` — Worker Autoscaling & Real Deployment Automation (Fix Ansible + Add K8s/Helm)
- **Problem:** `terraform/main.tf` is mocked (`terraform_data`), `ansible/deploy.yml` pulls nonexistent `docker.io/library/sentinelci-*` images and omits env vars, and no Kubernetes/autoscaling manifests exist.
- **Why It Matters:** Production CI/CD requires elastic worker capacity during burst traffic and reliable, zero-downtime deployment of SentinelCI itself.
- **Current Status:** `BROKEN` / `MOCKED`.
- **Exact Implementation Requirements:**
  1. Fix `ansible/deploy.yml` (parameterized registry URL, required env injection, health-gated rollout, remove raw port 8000 public exposure) OR migrate primary deployment to Helm chart (`infra/helm/sentinelci/`) with rolling updates, `PodDisruptionBudget`, HPA for API pods, and KEDA/HPA queue-depth autoscaling for workers.
  2. Add dedicated real cloud IaC under `infra/terraform/` (separate from the credential-free `terraform/` portfolio demo if kept for demos) with remote state backend, state locking, managed Postgres, encrypted S3 (public access blocked), Redis, KMS keys, and least-privilege IAM roles.
- **Relevant Files:** `ansible/deploy.yml`, new `infra/helm/`, new `infra/terraform/`.
- **Dependencies:** `OBJ-018`, `OBJ-019`.
- **Priority:** High | **Complexity:** L
- **Definition of Done:** `terraform validate`/`plan` passes on real cloud modules; Helm chart deploys cleanly to a local `kind`/`k3s` or staging cluster with passing readiness probes, zero-downtime rolling update, and verified rollback.
- **Testing & Verification:** Deploy to ephemeral staging cluster, run rolling upgrade under synthetic load (0 dropped requests), simulate bad image rollout and verify automated rollback.

---

### Milestone 6: Authentication, Authorization & Platform Security
*Goal: Enforce deny-by-default authentication, tenant-scoped RBAC, KMS secrets management, log redaction, and HTTP/edge security hardening.*

#### `OBJ-021` — User Authentication (OIDC / GitHub OAuth) & Scoped API Tokens
- **Problem:** Zero authentication exists on any FastAPI endpoint.
- **Why It Matters:** Without AuthN, any network caller can upload artifacts, trigger events, and read/mutate platform state.
- **Current Status:** `MISSING`.
- **Exact Implementation Requirements:**
  1. Implement OIDC / GitHub OAuth2 login flow issuing `HttpOnly`, `Secure`, `SameSite=Lax` signed sessions (or short-lived JWTs + rotating refresh tokens).
  2. Implement Personal/Project API Keys (prefixed e.g. `sci_...`, stored strictly as SHA-256/Argon2 hashes with explicit scopes and expiry dates).
  3. Apply deny-by-default authentication dependency on all `/api/v1/*` routes (only `/healthz`, `/readyz`, `/api/v1/webhooks/*`, and OAuth login/callback are public).
- **Relevant Files:** New `app/auth/oidc.py`, `app/auth/tokens.py`, `app/auth/dependencies.py`, `app/main.py`.
- **Dependencies:** `OBJ-005`, `OBJ-006`.
- **Priority:** Critical | **Complexity:** L
- **Definition of Done:** Unauthenticated request to any protected route returns `401`; expired/revoked tokens rejected; API keys are never stored or returned in plaintext after creation.
- **Testing & Verification:** AuthN unit & integration tests verifying login flow, token expiry, revocation, and `401` across every protected route.

#### `OBJ-022` — Multi-Tenant RBAC, Row Isolation & Append-Only Audit Logging
- **Problem:** No multi-tenant authorization boundaries or audit logs exist.
- **Why It Matters:** Prevents cross-project data leakage (IDOR) and satisfies enterprise accountability requirements.
- **Current Status:** `MISSING`.
- **Exact Implementation Requirements:**
  1. Enforce role matrix (`owner`, `admin`, `maintainer`, `developer`, `viewer`) via explicit FastAPI permission dependencies on every endpoint.
  2. Scope every database query by `organization_id` (and enable PostgreSQL Row-Level Security policies as defense-in-depth).
  3. Write append-only `audit_logs` records for all auth events, role changes, secret mutations, policy edits, waiver approvals, and manual deployments.
- **Relevant Files:** New `app/auth/rbac.py`, `app/services/audit_service.py`, `app/db/rls.sql`.
- **Dependencies:** `OBJ-005`, `OBJ-021`.
- **Priority:** Critical | **Complexity:** L
- **Definition of Done:** Automated cross-tenant test suite confirms User A (`org_1`) receives `403`/`404` on every `org_2` resource; `viewer` cannot trigger runs, create waivers, or mutate secrets; all privileged mutations appear in `audit_logs`.
- **Testing & Verification:** Matrix RBAC test suite across all 5 roles × all endpoints + cross-tenant IDOR tests.

#### `OBJ-023` — KMS-Backed Secrets Vault & Streaming Worker Log Redaction
- **Problem:** No encrypted secrets store exists; no secret masking exists in logs; `aws_service.py` has hardcoded `test` defaults.
- **Why It Matters:** Secrets leakage in databases or CI logs is the most common catastrophic breach in CI/CD platforms.
- **Current Status:** `BROKEN` / `MISSING`.
- **Exact Implementation Requirements:**
  1. Implement `POST/DELETE/LIST /api/v1/projects/{id}/secrets` (write-only—never return decrypted values via API) using envelope encryption (`AES-256-GCM` DEK wrapped by AWS KMS / HashiCorp Vault; local dev KMS provider for LocalStack).
  2. Support project-level and environment-level secrets; strictly block secret delivery to `untrusted_fork` runs.
  3. Implement streaming secret scrubber in worker log pipeline masking verbatim, Base64, URL-encoded, and JSON-escaped secret variants with `[REDACTED]` before logs leave the worker.
- **Relevant Files:** New `app/services/secrets_service.py`, `app/api/v1/secrets.py`, `worker/redactor.py`.
- **Dependencies:** `OBJ-005`, `OBJ-022`.
- **Priority:** Critical | **Complexity:** L
- **Definition of Done:** DB rows contain only ciphertext + key metadata; worker job printing secret verbatim and in base64 produces `[REDACTED]` in stored logs and UI; fork PR job receives zero project secrets.
- **Testing & Verification:** Secrets exposure test suite inspecting DB rows, live SSE stream, archived S3 logs, and Discord payloads for zero leaked bytes.

#### `OBJ-024` — Edge Hardening: TLS, Strict CORS, Security Headers & Rate Limiting
- **Problem:** `app/main.py` sets `CORSMiddleware(allow_origins=["*"])`, Nginx runs HTTP-only on port 80 with zero security headers or rate limits, and `app/dashboard/vercel.json` omits CSP and `X-Frame-Options`.
- **Why It Matters:** Protects browser sessions, stops CSRF/clickjacking/XSS amplification, and prevents unauthenticated API abuse.
- **Current Status:** `BROKEN` / `PARTIAL`.
- **Exact Implementation Requirements:**
  1. Replace `allow_origins=["*"]` with explicit environment-configured `ALLOWED_ORIGINS` allowlist; restrict methods and headers.
  2. Enforce HTTPS/TLS 1.3 at reverse proxy/ingress with HSTS (`max-age=63072000; includeSubDomains`), `Content-Security-Policy` (no `unsafe-inline` scripts), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`.
  3. Run Nginx unprivileged (`nginxinc/nginx-unprivileged`, non-root) and configure explicit `client_max_body_size 10m`, proxy timeouts, and token-bucket rate limiting (`limit_req_zone` + Redis-backed FastAPI rate limiter).
  4. Sanitize all API error responses so internal exceptions, ARNs, and internal hostnames are never returned to clients.
- **Relevant Files:** `app/main.py`, `deploy/nginx/default.conf`, `Dockerfile.proxy`, `app/dashboard/vercel.json`.
- **Dependencies:** `OBJ-021`.
- **Priority:** Critical | **Complexity:** M
- **Definition of Done:** Security header scanner confirms HSTS, CSP, `X-Frame-Options`, `X-Content-Type-Options`; cross-origin request from unapproved origin blocked; burst > rate limit returns `429`; 5xx errors return opaque correlation ID only.
- **Testing & Verification:** Automated HTTP header, CORS preflight, rate-limit `429`, and error sanitization integration tests.

---

### Milestone 7: Frontend Refinement & Developer Experience
*Goal: Evolve the static single-repo portfolio dashboard into an authenticated, live, accessible, multi-project engineering console.*

#### `OBJ-025` — Live API-Driven Multi-Project Dashboard & Navigation
- **Problem:** Dashboard reads static committed `latest.json`/`history.json`, hardcodes `NR0498/sentinelci`, ignores `/api/artifacts` and `/api/notifications`, and swallows fetch failures silently.
- **Why It Matters:** Operators and developers need live, accurate multi-project status, clear error handling, and zero stale mocked data.
- **Current Status:** `PARTIAL` / `MOCKED`.
- **Exact Implementation Requirements:**
  1. Migrate frontend to a structured TypeScript SPA (e.g., Vite + React/TypeScript, or cleanly modularized build) while preserving SentinelCI's clean dark visual identity (keep optional read-only demo flag only if explicitly configured).
  2. Implement authenticated views backed by `/api/v1/*`: Organization/Project switcher, Project Overview (live KPIs + DB-backed trend chart), Pipeline Runs list & interactive DAG Graph, Live SSE Step Log Viewer, Artifacts & SBOM Browser, Notification History.
  3. Eliminate silent `Promise.allSettled` swallowing: every panel renders explicit loading skeletons, empty states, and actionable error banners with Retry buttons.
- **Relevant Files:** `app/dashboard/` (or new `web/` built to static bundle served by ingress/Vercel).
- **Dependencies:** `OBJ-006`, `OBJ-010`, `OBJ-021`.
- **Priority:** High | **Complexity:** XL
- **Definition of Done:** Zero references to static `latest.json`/`history.json` or hardcoded `NR0498/sentinelci` in production mode; live run triggers update dashboard & DAG status automatically; simulated 500/429 API errors display clear retry banners.
- **Testing & Verification:** Playwright E2E tests covering login, project switch, run monitoring, SSE log tailing, artifact download, and simulated API failure states.

#### `OBJ-026` — Vulnerability Triage UI, Waiver Workflow & Project Settings
- **Problem:** Vulnerability section is read-only; no filtering, waiver management, secret configuration, or notification channel settings exist in UI.
- **Why It Matters:** Closes the DevSecOps loop so teams can actually resolve or formally accept findings and manage their repositories self-service.
- **Current Status:** `MISSING`.
- **Exact Implementation Requirements:**
  1. Build filterable/sortable Findings table (filter by severity, scanner category, status `open|waived|fixed`, branch) with detail drawer showing advisory link, file/line or package path, remediation guidance, and Waiver request/approval modal (RBAC-gated).
  2. Build Project Settings UI: connected Git repo status, security policy editor, write-only Secrets manager, Environment approval rules, and Discord/Slack webhook configuration (with Test Delivery button).
- **Relevant Files:** `web/src/pages/Findings*`, `web/src/pages/Settings*`.
- **Dependencies:** `OBJ-016`, `OBJ-022`, `OBJ-023`, `OBJ-025`.
- **Priority:** High | **Complexity:** L
- **Definition of Done:** Authorized user can filter findings, approve a time-bound waiver (seeing gate status update), add a write-only secret, and test a Discord notification—while `viewer` role sees read-only controls.
- **Testing & Verification:** Playwright E2E tests for both `maintainer` and `viewer` roles across findings, waivers, policies, and secrets UI.

#### `OBJ-027` — Responsive UX, Accessibility (WCAG 2.1 AA) & Cross-Platform DX
- **Problem:** `styles.css` uses `9px`–`10px` fonts, low-contrast `#606c74` footer text, and hides `<nav>` completely at `<=760px` with no mobile drawer; helper scripts are Windows `.ps1`-only.
- **Why It Matters:** Ensures usability across viewports, keyboard/screen-reader accessibility, and smooth developer onboarding on Linux/macOS/Windows.
- **Current Status:** `PARTIAL` / `BROKEN` (mobile nav).
- **Exact Implementation Requirements:**
  1. Enforce WCAG 2.1 AA across all views: minimum `12px` meta / `14px` body typography, `>=4.5:1` text contrast, visible focus rings, semantic landmarks, keyboard-operable modals/drawers, and an accessible mobile navigation drawer at `<=760px`.
  2. Add cross-platform `Makefile` / `justfile` + `.env.example` so any developer can boot the full stack (Postgres + Redis + LocalStack + API + Worker + Frontend) with one command on Linux, macOS, or Windows.
  3. Add `SECURITY.md` and keep `README.md` synchronized with actual commands and behavior.
- **Relevant Files:** `app/dashboard/styles.css` / `web/`, `Makefile`, `.env.example`, `README.md`, `SECURITY.md`.
- **Dependencies:** `OBJ-025`.
- **Priority:** Medium | **Complexity:** M
- **Definition of Done:** `axe-core` Playwright scan reports 0 critical/serious WCAG 2.1 AA violations at `375px`, `768px`, and `1440px`; fresh developer setup succeeds from clean clone in `< 5 minutes` using `.env.example`.
- **Testing & Verification:** Automated Playwright responsive + `axe-core` audit in CI; fresh-environment onboarding test on Linux and Windows.

---

### Milestone 8: Observability, Performance & Reliability
*Goal: Make the platform observable, fast under load, and resilient to partial outages.*

#### `OBJ-028` — Structured Logging, Prometheus Metrics & OpenTelemetry Tracing
- **Problem:** Only basic plaintext stdout request logging exists (`app/main.py:13-53`); zero metrics, traces, or correlation IDs.
- **Why It Matters:** Production operations require visibility into API latency, queue depth, worker health, scanner failure rates, and end-to-end trace propagation.
- **Current Status:** `PARTIAL` (plaintext logs only).
- **Exact Implementation Requirements:**
  1. Emit structured JSON logs (`structlog`) with `request_id`, `trace_id`, `org_id`, `run_id`, `latency_ms`, and `status_code` across FastAPI and workers.
  2. Instrument FastAPI, SQLAlchemy, Redis, and workers with OpenTelemetry (`opentelemetry-sdk`, OTLP exporter) and expose Prometheus `/metrics` (authenticated/internal-only port).
  3. Track key golden signals & domain metrics: `http_requests_total`, `http_request_duration_seconds`, `sentinelci_queue_depth`, `sentinelci_job_duration_seconds`, `sentinelci_gate_decisions_total{outcome}`, `sentinelci_scanner_errors_total{scanner}`, `sentinelci_worker_active_jobs`.
  4. Define alerting rules (API 5xx >1%, queue lag >5m, worker heartbeat loss, DB pool saturation, scanner error spike).
- **Relevant Files:** New `app/observability/`, `worker/observability.py`, `infra/monitoring/` (Prometheus rules + Grafana JSON dashboards).
- **Dependencies:** `OBJ-006`, `OBJ-018`.
- **Priority:** High | **Complexity:** M
- **Definition of Done:** End-to-end trace spans connect HTTP webhook -> queue -> worker sandbox -> DB update; Prometheus scrapes all custom metrics; synthetic alert fires in staging.
- **Testing & Verification:** Integration test asserting JSON log schema + `X-Request-ID` propagation + `/metrics` payload presence for all domain counters.

#### `OBJ-029` — Performance Optimization, Connection Pooling & Resilience Patterns
- **Problem:** Synchronous calls, no DB connection pooling, no circuit breakers/retries on outbound calls, and no load-tested concurrency baselines.
- **Why It Matters:** Prevents cascading outages when GitHub, Discord, S3, or Trivy advisory registries experience transient slowdowns.
- **Current Status:** `MISSING`.
- **Exact Implementation Requirements:**
  1. Configure SQLAlchemy async pool limits + PgBouncer (or tuned pool sizing), Redis connection pooling, and Trivy vulnerability DB mirror/cache volume shared read-only with workers (eliminating repeated external DB downloads).
  2. Add bounded timeouts, jittered exponential backoff retries, and circuit breakers on outbound GitHub API, S3, and webhook HTTP clients.
  3. Add database backup automation (`pg_dump`/managed PITR) with documented RTO (`<= 30 min`) and RPO (`<= 5 min`).
- **Relevant Files:** `app/db/session.py`, `app/integrations/`, `infra/terraform/`, `docs/RUNBOOKS.md`.
- **Dependencies:** `OBJ-007`, `OBJ-028`.
- **Priority:** High | **Complexity:** M
- **Definition of Done:** Simulated GitHub 503 outage degrades gracefully without crashing API/workers; API sustains target load (`100 RPS`, p95 `< 250ms`, 0% 5xx); DB restore drill verified in staging.
- **Testing & Verification:** Chaos/fault-injection test (mock 503/timeout on GitHub & Discord) + k6/Locust load test + timed staging backup/restore drill.

---

### Milestone 9: Testing, Quality Assurance & Security Validation
*Goal: Execute the complete testing pyramid—unit, integration, E2E, security/isolation, chaos, and load testing—with measurable acceptance gates.*

#### `OBJ-030` — Expand Automated Unit, Integration & E2E Test Suites
- **Problem:** Only 12 tests exist (`aws_service.py` 36% covered; `report.py`, `verify_localstack.py`, frontend 0% covered; zero E2E/integration tests).
- **Why It Matters:** Prevents regressions across core normalization, orchestration, RBAC, and UI flows.
- **Current Status:** `PARTIAL` (12 unit tests only).
- **Exact Implementation Requirements:**
  1. Achieve `>= 85%` line/branch coverage across `sentinelci_core/`, `app/`, and `worker/` with real PostgreSQL, Redis, and LocalStack integration tests (no mocking away critical DB/S3 SQL/SDK bugs).
  2. Implement Playwright E2E suite executing complete user journeys (OAuth login -> connect repo -> webhook trigger -> pipeline execution -> live logs -> vulnerability finding -> waiver -> re-run pass).
  3. Add scanner accuracy benchmark suite measuring precision/recall (FP/FN) against curated vulnerable & clean fixtures across SAST, SCA, Container, Secrets, and IaC.
- **Relevant Files:** `tests/unit/`, `tests/integration/`, `tests/e2e/`, `tests/scanner_benchmarks/`.
- **Dependencies:** Milestones 0–8.
- **Priority:** Critical | **Complexity:** L
- **Definition of Done:** CI executes full unit + integration + E2E + scanner benchmark suites on every PR; `>= 85%` coverage gate enforced; 0 flaky failures over 5 consecutive runs.
- **Testing & Verification:** Inspect CI run artifacts, coverage reports, Playwright trace videos, and scanner accuracy matrix.

#### `OBJ-031` — Security Penetration, Sandbox Isolation & Load Certification Suite
- **Problem:** No automated or manual validation of tenant isolation, sandbox escape resistance, secrets scrubbing, or concurrency stress exists.
- **Why It Matters:** Unit tests passing does NOT prove a CI/CD platform is safe to run untrusted code.
- **Current Status:** `MISSING`.
- **Exact Implementation Requirements:**
  1. Execute full automated security validation suite defined in `docs/SECURITY_THREAT_MODEL.md` Section 8 (IDOR matrix, webhook forgery/replay, sandbox escape, metadata SSRF, fork bomb, memory/disk bomb, secret log-redaction tests, SSRF webhook tests).
  2. Execute concurrency & soak test: 50 concurrent pipeline runs across 5 tenants for 2 hours, verifying zero cross-tenant leakage, zero memory leaks, and `< 0.1%` non-user error rate.
  3. Conduct independent security review / penetration test and remediate all Critical and High findings prior to launch.
- **Relevant Files:** `tests/security/`, `tests/load/`, security sign-off report.
- **Dependencies:** `OBJ-019`, `OBJ-022`, `OBJ-023`, `OBJ-024`, `OBJ-030`.
- **Priority:** Critical | **Complexity:** L
- **Definition of Done:** 100% pass rate on automated security/isolation suite; soak test meets SLOs; independent security review has 0 open Critical/High findings.
- **Testing & Verification:** Archived automated security test logs, load test k6/Locust report, and signed pentest remediation report.

---

### Milestone 10: Deployment, Production Infrastructure & Launch Readiness
*Goal: Provision hardened staging and production environments, establish operational runbooks, and execute controlled launch.*

#### `OBJ-032` — Production Infrastructure Provisioning, Self-CI/CD & Operations Readiness
- **Problem:** No production environment, automated CD pipeline for SentinelCI itself, incident runbooks, or disaster recovery drills exist.
- **Why It Matters:** Operating a multi-tenant CI/CD service reliably requires reproducible IaC, automated safe deploys, alerting, and tested recovery procedures.
- **Current Status:** `MISSING` / `MOCKED`.
- **Exact Implementation Requirements:**
  1. Provision isolated `staging` and `production` cloud environments via Terraform (remote encrypted state + locking, VPC private subnets for DB/Redis/workers, TLS certificates, KMS keys, WAF/rate limiting).
  2. Configure SentinelCI's own release pipeline: tag-triggered signed multi-stage container build -> SBOM + Trivy + Semgrep + Gitleaks -> Cosign sign -> deploy staging -> automated smoke + E2E tests -> manual approval -> rolling production deploy with automatic health rollback.
  3. Write operational runbooks (`docs/RUNBOOKS.md`): worker outage, queue backlog, compromised secret/key rotation, DB failover/PITR restore, malicious tenant abuse suspension.
  4. Complete 100% of `docs/PRODUCTION_CHECKLIST.md` and run a limited private beta before opening public signups.
- **Relevant Files:** `infra/terraform/`, `infra/helm/`, `.github/workflows/release.yml`, `docs/RUNBOOKS.md`, `docs/PRODUCTION_CHECKLIST.md`.
- **Dependencies:** `OBJ-020`, `OBJ-028`, `OBJ-029`, `OBJ-031`.
- **Priority:** Critical | **Complexity:** L
- **Definition of Done:** Staging and production deployed strictly via IaC + signed images; disaster recovery backup restore drill completed within RTO/RPO; 100% of Critical/High items in `PRODUCTION_CHECKLIST.md` verified.
- **Testing & Verification:** Production smoke tests, synthetic monitoring green for 72h in staging, completed DR drill log, and checklist sign-off.

---

## 3. Comprehensive Testing & Validation Strategy (Phase 6)

> **Core Principle:** Passing unit tests is necessary but **never sufficient** to mark a CI/CD and DevSecOps subsystem production-ready. Every subsystem requires layered verification across correctness, failure modes, security boundaries, and scale.

### 3.1 Existing Test Coverage Baseline (Verified 2026-12-24)
| Module | Existing Tests | Line Coverage | Assessment |
|---|---|---|---|
| `app/main.py` | `app/test_main.py` (7 API tests, all AWS calls monkeypatched) | 85% | Shallow; no auth, error-path, or large-upload tests |
| `app/artifact_analysis.py` | `app/test_main.py` (3 analyzer tests) | 82% | Missed verified substring false-PASS bug & negative count bug |
| `app/aws_service.py` | **0 direct tests** (monkeypatched out) | **36%** | Untested S3/SNS/SQS logic; missed N+1 & pagination bugs |
| `scripts/build_pipeline_result.py` | `app/test_pipeline_result.py` (1 happy-path test) | Not measured in `--cov=app` | Missed fail-open gate, alias double-counting, and `pip-audit` severity distortion |
| `scripts/discord_notify.py` | `app/test_pipeline_result.py` (1 payload test) | Not measured in `--cov=app` | No HTTP delivery, error, or SSRF tests |
| `report.py` | **0 tests** | **0%** | Divergent scoring formula went unnoticed |
| `scripts/verify_localstack.py` | **0 tests** | **0%** | Missing default file path broke CI Stage 18 |
| `app/dashboard/app.js` | **0 tests** | **0%** | Silent `Promise.allSettled` failures & broken mobile nav |

### 3.2 Full 21-Dimension Test Matrix & Acceptance Criteria

| # | Testing Dimension | Scope & Methodology | Required Test Infrastructure | Measurable Acceptance Criteria |
|---|---|---|---|---|
| 1 | **Unit Testing** | Pure logic: `sentinelci_core` (normalizer, scorer, gate, pipeline YAML parser), RBAC evaluators, secret redactor, URL validators | `pytest`, `pytest-cov`, `hypothesis` (property tests) | `>=85%` line/branch coverage across `sentinelci_core`, `app`, `worker`; 0 skipped/xfail security assertions |
| 2 | **Backend Integration Testing** | SQLAlchemy models, Alembic migrations, Redis queue, S3/SNS/SQS storage service against real engines | Docker Compose / Testcontainers (Postgres 16, Redis 7, LocalStack 4.x) | 100% migrations upgrade/downgrade cleanly; real S3 pagination (50+ objects), SQS ACK/DLQ, and DB constraints pass |
| 3 | **API Testing** | Every `/api/v1/*` route: schema validation, status codes, pagination, CORS, headers, rate limits, error sanitization | `httpx.AsyncClient`, OpenAPI schema validator (`schemathesis`) | 0 undocumented 500s under fuzzing; 100% responses conform to OpenAPI schema; no raw stack traces/ARNs leaked |
| 4 | **End-to-End (E2E) Testing** | Full browser journeys: OAuth login -> import repo -> trigger run -> tail live logs -> inspect findings -> waive -> re-run | Playwright against full ephemeral staging stack | 100% critical user flows pass deterministically across 5 consecutive runs |
| 5 | **Pipeline Execution Testing** | Multi-job DAGs (`needs`), parallel fan-out, step timeouts, cancellation, retries, artifacts, exit codes | Control plane + 2+ live worker containers | Diamond DAG orders correctly; timeout kills runaway step within `timeout + 10s`; cancel halts downstream jobs |
| 6 | **Git Webhook Testing** | Valid `push`/`pull_request`/fork PR payloads, tampered HMAC signatures, missing headers, duplicate delivery IDs | Signed test payload generator + FastAPI test client | Valid -> `202` + 1 run; invalid HMAC -> `401`; duplicate delivery -> `200` + 0 extra runs; fork PR -> `untrusted_fork` |
| 7 | **Build & Deployment Testing** | Multi-stage Docker builds (rootless Kaniko/BuildKit), SBOM + Cosign sign/verify, staging Helm rollout & bad-release rollback | Local registry + `kind`/`k3s` staging cluster | Prod image has 0 dev tools & non-root UID; signed image verifies; unhealthy canary auto-rolls back with 0 dropped requests |
| 8 | **Security Scanner Validation** | Validate real CLI execution of Trivy (OS+lib+IaC+SBOM), Semgrep, Gitleaks—never mock scanner output alone | Pinned scanner container images + benchmark repos | Every scanner executes cleanly, emits valid JSON/SARIF, and missing/corrupt scanner output fails gate closed |
| 9 | **Vulnerability Detection Accuracy** | Curated benchmark repos containing known CVEs (Python, Debian OS), SAST flaws (SQLi/XSS/CMDi), synthetic secrets, bad Dockerfiles/TF | Versioned `tests/scanner_benchmarks/` fixtures with ground-truth manifest | `100%` recall on seeded Critical/High benchmark vulnerabilities; exact normalized severity & fixed-version extraction |
| 10 | **False-Positive & False-Negative Evaluation** | Clean reference repos (negative controls) + adversarial report inputs (`"follow"`, negative counts, alias overlaps) | Clean + vulnerable + adversarial fixture corpus | `0%` false-negative on fail-closed gates; `0` duplicate counts across CVE/GHSA/PYSEC aliases; `<5%` FP rate on clean fixtures |
| 11 | **Authentication & Authorization Testing** | Unauthenticated calls, expired/tampered JWTs, revoked API keys, full 5-role RBAC permission matrix | Automated pytest auth/RBAC matrix runner | `100%` protected endpoints return `401` unauthenticated; `100%` unauthorized role actions return `403` |
| 12 | **Multi-Tenant Isolation Testing** | Cross-org/cross-project IDOR on runs, logs, findings, waivers, secrets, caches, S3 presigned URLs | 2+ seeded test orgs + automated cross-tenant access suite | `0` bytes of Org B data accessible by Org A across API, DB (RLS), S3, and build cache |
| 13 | **Container Isolation Testing** | Adversarial jobs: host filesystem mount, `/var/run/docker.sock`, `CAP_SYS_ADMIN`, IMDS `169.254.169.254`, control-plane DB `5432` probe | Hardened sandbox worker (gVisor/Kata/Firecracker) | `100%` escape/egress attempts blocked; host & sibling jobs remain completely unaffected |
| 14 | **Secrets Exposure Testing** | Job echoes secrets raw, Base64, URL-encoded, JSON-escaped; fork PR attempts to read project secrets | Worker + SSE stream + S3 log store + mock Discord receiver | `0` secret bytes present in SSE logs, archived S3 logs, API responses, or Discord payloads; fork PR receives `0` secrets |
| 15 | **Resource Exhaustion Testing** | Fork bomb (`PID` exhaustion), memory allocation bomb, 10 GB disk write, 50 MB upload flood, API request burst | Sandbox worker + Nginx/FastAPI ingress | Sandbox killed cleanly by cgroups/timeout; API returns `413`/`429`; control plane stays healthy (`<250ms` p95) |
| 16 | **Failure Recovery Testing** | Kill worker mid-job (`SIGKILL`), restart Redis, simulate GitHub 503 outage, execute DB backup/restore drill | Chaos scripts in staging cluster | Expired worker lease requeued within 60s; GitHub 503 retries/degrades without API crash; DB restored within RTO (`<=30m`) |
| 17 | **Load & Concurrency Testing** | Sustained API load + 50 concurrent multi-tenant pipeline runs for 2h soak test | `k6` or `Locust` + Prometheus metrics monitoring | API p95 `<250ms`, error rate `<0.1%`, 0 memory leaks, worker autoscaling scales up & down cleanly |
| 18 | **Frontend Responsiveness Testing** | Visual layout, overflow, touch targets, and mobile nav drawer across viewports | Playwright (`375x812`, `768x1024`, `1440x900`) | Zero horizontal overflow, functional mobile menu, zero overlapping/clipped components |
| 19 | **Accessibility Testing** | WCAG 2.1 AA audit (contrast, font sizes, keyboard navigation, ARIA labels, focus management, reduced motion) | Playwright + `@axe-core/playwright` | `0` Critical or Serious WCAG 2.1 AA violations across all pages and interactive modals |
| 20 | **Database Integrity Testing** | Concurrent state updates (optimistic/row locking), foreign key cascades, unique delivery IDs, backup/restore checksums | Postgres 16 + concurrent pytest workers | `0` duplicate runs on concurrent identical webhooks; `0` orphaned rows; restored DB matches pre-backup row checksums |
| 21 | **Production Deployment Verification** | Fresh IaC plan/apply, TLS cert validity, security headers, `/healthz` & `/readyz`, signed canary run, monitoring alerts | Staging & Production smoke test runner | `100%` smoke tests pass post-deploy; TLS Grade A; all Prometheus targets UP; synthetic canary pipeline passes end-to-end |

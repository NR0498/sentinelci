# SentinelCI — Production Readiness Gap Analysis

**Assessment Date:** 2026-12-24  
**Baseline Audited:** `codex/localstack-dashboard-proof` (`c49789a`)  
**Verdict:** **NOT PRODUCTION-READY** for multi-user CI/CD or enterprise DevSecOps workloads. SentinelCI is currently a single-repository portfolio/demo project with multiple Critical security, architectural, and reliability gaps that must be resolved before accepting real users or executing user-controlled code.

---

## 1. Executive Gap Matrix (All 22 Production Dimensions)

| # | Dimension | Readiness | Priority | Core Gap Summary |
|---|---|---|---|---|
| 1 | **Product Functionality & Completeness** | Early Demo | **Critical** | Single hardcoded repo; no project CRUD, pipeline config, finding triage, or real run history. |
| 2 | **CI/CD Execution Reliability** | External Only | **Critical** | No SentinelCI execution engine; CI Stage 18 broken (`final-report-pass.txt` missing); Jenkinsfile out of sync with GHA. |
| 3 | **Pipeline Orchestration & Scheduling** | Missing | **Critical** | No DAG scheduler, job queue, worker leases, concurrency controls, retries, or cancellation. |
| 4 | **Build & Deployment Automation** | Broken / Demo | **High** | Prod Dockerfile ships test tools; Ansible pulls non-existent `docker.io/library/sentinelci-*` and omits env vars; no rollback. |
| 5 | **Git Provider Integrations** | Minimal | **Critical** | Unauthenticated browser GitHub API fetch (60 req/hr); no GitHub App, OAuth, webhooks, or Checks API. |
| 6 | **DevSecOps Capabilities** | Narrow | **High** | Only `pip-audit` + Trivy library scan; missing SAST, secret scanning, IaC scanning, OS CVE scanning in GHA, SBOM, signing. |
| 7 | **Security Scanning Accuracy & Reliability** | Defective | **Critical** | **Fail-open gate**; false-PASS substring bug (`"low"` in `"follow"`); divergent scoring (`report.py` vs `build_pipeline_result.py`); `pip-audit` severity distortion & alias double-counting. |
| 8 | **Authentication & Authorization** | Missing | **Critical** | Zero AuthN/AuthZ on any API endpoint; `/users/{id}` is a stub; wildcard CORS `*`. |
| 9 | **Multi-User & Multi-Project Isolation** | Missing | **Critical** | Single global S3 bucket/SQS queue/static JSON; zero tenant boundaries. |
| 10 | **Backend Architecture & API Reliability** | Prototype | **High** | Sync boto3 client recreated per request; N+1 S3 `head_object`; broken `MaxKeys=20` sorting; unbounded upload memory read; non-deleting SQS consumer. |
| 11 | **Database Architecture & Data Integrity** | Missing | **Critical** | Zero database; state lives in static git JSON and LocalStack object metadata. |
| 12 | **Execution Isolation & Sandboxing** | Missing / Unsafe | **Critical** | No sandboxed runner; local Jenkins executes repo scripts directly on host OS. |
| 13 | **Secrets & Credential Management** | Insecure | **Critical** | Hardcoded `test`/`test` AWS defaults; no KMS/vault; no secret redaction in logs; no rotation. |
| 14 | **Frontend Architecture & UI/UX** | Portfolio Static | **Medium** | Static JSON data; silent fetch errors leaving `"Loading"` forever; `/api/artifacts` & `/api/notifications` disconnected; 9–10px fonts; no mobile menu. |
| 15 | **Performance & Scalability** | Unscalable | **High** | Single-container; N+1 S3 calls; 3x redundant Trivy scans; no caching, pagination, or horizontal autoscaling. |
| 16 | **Observability & Monitoring** | Minimal | **High** | Plaintext stdout logging only; no correlation IDs, Prometheus metrics, OpenTelemetry traces, SLOs, or alerting. |
| 17 | **Error Handling & Recovery** | Weak | **High** | Silent `Promise.allSettled` UI failures; swallowed `pip-audit` errors (`\|\| true`); no circuit breakers, DLQ, or disaster recovery. |
| 18 | **Testing & Quality Assurance** | Low Coverage | **High** | Only 12 unit tests (36% coverage on `aws_service.py`, 0% on `report.py`, `verify_localstack.py`, JS frontend); zero E2E, security, or load tests. |
| 19 | **Application & Infrastructure Security** | Vulnerable | **Critical** | GHA expression injection (`image_tag`), Jenkins shell injection, unpinned GHA tags/base digests, HTTP-only Nginx without security headers, 95 MB `jenkins.war` in Git. |
| 20 | **Documentation & Developer Experience** | Drifted | **Medium** | Good initial docs, but README/proof docs contradict actual dashboard behavior; 2,999 `.venv` files tracked in Git; Windows-only scripts. |
| 21 | **Deployment & CI/CD Infrastructure** | Mocked | **High** | Terraform is 100% `terraform_data` no-ops; Ansible defaults fail; no staging/prod pipelines or immutable release artifacts. |
| 22 | **Privacy & Compliance Considerations** | Missing | **Medium** | No audit logs, data retention/deletion policies, encryption-at-rest verification, or PII handling controls. |

---

## 2. Detailed Dimension-by-Dimension Assessment

### 1. Product Functionality & Completeness (`Priority: Critical`)
- **Existing Implementation:** Single-repo evidence normalization (`scripts/build_pipeline_result.py`), LocalStack artifact upload proof (`app/aws_service.py`), static Vercel portfolio dashboard (`app/dashboard/`).
- **Missing Capabilities:** Project/repo CRUD, pipeline definitions, interactive run triggers, log viewer, vulnerability triage/waivers, environment management, multi-channel notifications.
- **Technical Risks:** Users cannot onboard their own repositories or use SentinelCI outside this demo repo.
- **Recommended Improvements:** Implement core domain model (Organizations, Projects, Pipelines, Runs, Findings, Waivers) backed by PostgreSQL and authenticated REST APIs.

### 2. CI/CD Execution Reliability (`Priority: Critical`)
- **Existing Implementation:** `.github/workflows/ci.yml` (20 stages) and `Jenkinsfile` (11 stages).
- **Missing Capabilities:** Consistent cross-runner execution, verified auto-deploy step (Stage 18 currently calls `verify_localstack.py` without specifying `final-report.txt`, causing failure when `auto_deploy=true`), readiness waits for FastAPI/Nginx.
- **Technical Risks:** Silent pipeline drift between GHA and Jenkins; flaky race conditions between container start and health probes; false-green security gates.
- **Recommended Improvements:** Fix Stage 18 immediately, align or deprecate divergent Jenkins stages, and build a deterministic SentinelCI control plane + worker runtime.

### 3. Pipeline Orchestration & Scheduling (`Priority: Critical`)
- **Existing Implementation:** None inside SentinelCI (sequential single job in GHA).
- **Missing Capabilities:** DAG dependency resolver, job queue, concurrency quotas, worker heartbeat/lease management, step retries, manual cancellation, matrix execution.
- **Technical Risks:** Cannot schedule concurrent builds, recover from crashed workers, or enforce per-tenant fairness.
- **Recommended Improvements:** Implement a DB-backed pipeline state machine + durable job queue (Redis Streams/Celery or SQS+DLQ) with lease expiration and idempotent transitions.

### 4. Build & Deployment Automation (`Priority: High`)
- **Existing Implementation:** `Dockerfile`, `Dockerfile.proxy`, `docker-compose.demo.yml`, `ansible/deploy.yml`.
- **Missing Capabilities:** Multi-stage production Dockerfile (currently installs `pytest`, `pytest-cov`, `flake8` and copies tests into runtime container), registry push/pull with real credentials, health-gated deployments, automated rollback.
- **Technical Risks:** `ansible/deploy.yml:8-9` attempts to pull `docker.io/library/sentinelci-app:latest` (does not exist), omits AWS/LocalStack environment variables, exposes port `8000` directly alongside proxy port `8080`, and causes downtime by removing old containers before starting new ones.
- **Recommended Improvements:** Convert to multi-stage build, pin base image digests, fix Ansible/Helm deployment manifests, add container `HEALTHCHECK`s, and implement rolling/blue-green deployment with rollback.

### 5. Git Provider Integrations (`Priority: Critical`)
- **Existing Implementation:** Browser-side unauthenticated fetch to `https://api.github.com/repos/NR0498/sentinelci/actions/runs?per_page=5` (`app/dashboard/app.js:88-91`).
- **Missing Capabilities:** GitHub App integration, OAuth login, HMAC-SHA256 webhook ingestion, GitHub Checks API / Commit Status reporting, PR comment summaries, GitLab provider support.
- **Technical Risks:** Public API rate limiting (60 req/hr per viewer IP) breaks the dashboard under light traffic; private repositories cannot be accessed; commits cannot trigger SentinelCI directly.
- **Recommended Improvements:** Implement server-side GitHub App integration with signed webhooks, short-lived installation tokens, and Check Run status publishing.

### 6. DevSecOps Capabilities (`Priority: High`)
- **Existing Implementation:** `pip-audit` (Python SCA) + `Trivy` (container library vulnerabilities) + SARIF upload to GitHub Security.
- **Missing Capabilities:** SAST (Semgrep/Bandit), secret scanning (Gitleaks/TruffleHog), IaC scanning (`trivy config`/Checkov), OS package scanning in GHA (`vuln-type: library` excludes Debian OS CVEs), SBOM generation (CycloneDX/SPDX), artifact/image signing (Cosign/Sigstore), policy-as-code waivers.
- **Technical Risks:** Severe code vulnerabilities (SQLi, RCE), leaked credentials, vulnerable OS libraries (e.g., OpenSSL/glibc in `python:3.11-slim`), and misconfigured Dockerfiles/Terraform pass completely undetected.
- **Recommended Improvements:** Expand scanner pipeline to cover SAST, OS+library container CVEs, multi-language SCA, secrets, IaC, and CycloneDX SBOMs—all feeding one unified normalizer.

### 7. Security Scanning Accuracy & Reliability (`Priority: Critical`)
- **Existing Implementation:** `scripts/build_pipeline_result.py`, `app/artifact_analysis.py`, `report.py`.
- **Missing Capabilities:** Fail-closed evidence validation, canonical CVE/GHSA/PYSEC alias deduplication, real CVSS severity mapping for `pip-audit`, unified scoring module, false-positive/false-negative benchmark suite.
- **Technical Risks (Verified):**
  - **Fail-Open Gate:** Missing scan JSONs + failed tests/lint still yield `score=100`, `status="passed"`, `gate.passed=True`.
  - **False-PASS Bypass:** Any text file containing `"follow"`, `"workflow"`, or `"below"` triggers `re.search("low", ...)` and returns `PASS (100)`.
  - **Scoring Drift:** `report.py` scores `CVE-2021-33503` at `95/100`; `build_pipeline_result.py` scores it at `90/100`.
  - **False Severity Inflation & Double Counting:** `pip-audit` vulns default to `HIGH` regardless of true CVSS; identical flaws with `CVE` (Trivy) and `GHSA`/`PYSEC` (`pip-audit`) IDs are counted twice.
- **Recommended Improvements:** Consolidate all parsing/scoring/gating into one tested shared library (`sentinelci_core`), enforce fail-closed semantics, require word-boundary numeric regexes, and resolve advisory aliases.

### 8. Authentication & Authorization (`Priority: Critical`)
- **Existing Implementation:** None (`app/main.py` has zero auth middleware; `GET /users/{user_id}` returns hardcoded `test_user`).
- **Missing Capabilities:** OIDC/OAuth2 user authentication, JWT/session management, scoped API tokens for CLI/CI, RBAC (`owner/admin/maintainer/developer/viewer`), MFA enforcement for admins.
- **Technical Risks:** Complete unauthenticated access to upload arbitrary files, trigger SNS notifications, enumerate artifacts, and exhaust S3/SQS resources.
- **Recommended Improvements:** Implement OIDC/GitHub OAuth login, short-lived signed sessions/JWTs, scoped personal/project API keys (hashed at rest), and strict RBAC enforcement on every endpoint.

### 9. Multi-User & Multi-Project Isolation (`Priority: Critical`)
- **Existing Implementation:** Single shared S3 bucket (`sentinelci-artifacts`), single SNS topic, single SQS queue, single repo constant.
- **Missing Capabilities:** Tenant/Organization scoping in DB queries, per-project S3 prefixes/IAM policies, isolated build caches, isolated runner workspaces, strict authorization checks preventing IDOR.
- **Technical Risks:** Cross-project data leakage, cache poisoning across repositories, unauthorized secret access.
- **Recommended Improvements:** Enforce `organization_id` and `project_id` scoping at the repository/ORM layer (plus PostgreSQL Row-Level Security where appropriate) and isolate all caches/artifacts/workers per project.

### 10. Backend Architecture & API Reliability (`Priority: High`)
- **Existing Implementation:** FastAPI (`app/main.py`) + synchronous `AwsArtifactService` (`app/aws_service.py`).
- **Missing Capabilities:** Reusable boto3 client pool, streaming file uploads with size caps, database-backed pagination, SQS message deletion + DLQ, structured OpenAPI error schemas, request validation, rate limiting.
- **Technical Risks:**
  - `file_object.read()` loads arbitrarily large files into memory (OOM DoS).
  - `list_artifacts()` executes N+1 S3 `head_object` calls and slices first 20 keys alphabetically before sorting by `LastModified`, breaking recency after 20 uploads.
  - `receive_notifications()` never deletes SQS messages and crashes on non-JSON payloads.
  - Wildcard CORS (`allow_origins=["*"]`) allows arbitrary web origins to interact with the API.
- **Recommended Improvements:** Reuse SDK clients, cap upload sizes (e.g., 10 MB streaming), index artifact metadata in PostgreSQL, restrict CORS to explicit origins, add rate limiting (`slowapi`/ingress).

### 11. Database Architecture & Data Integrity (`Priority: Critical`)
- **Existing Implementation:** None.
- **Missing Capabilities:** PostgreSQL schema, Alembic migrations, foreign key constraints, unique idempotency indexes, transactional state updates, automated backups and PITR.
- **Technical Risks:** No durable audit trail, no atomic pipeline state transitions, impossible to query trends or manage findings across runs.
- **Recommended Improvements:** Introduce PostgreSQL + SQLAlchemy 2.0 + Alembic migrations with strict constraints, indexes, and automated backup/restore testing.

### 12. Execution Isolation & Sandboxing (`Priority: Critical`)
- **Existing Implementation:** None in SentinelCI; local Jenkins (`scripts/run-jenkins.ps1`) executes commands directly on host OS.
- **Missing Capabilities:** Ephemeral per-job sandboxed execution (gVisor/Kata/Firecracker microVMs), rootless container builds (Kaniko/BuildKit), dropped Linux capabilities, seccomp/AppArmor, read-only rootfs, network egress filtering blocking cloud metadata (`169.254.169.254`) and internal VPC services.
- **Technical Risks:** Executing untrusted repository code without strong isolation leads directly to container escape, host compromise, lateral movement, and cross-tenant secret theft.
- **Recommended Improvements:** Mandate ephemeral microVM or gVisor-isolated runners with zero Docker socket mounting, strict cgroup limits, and an egress-filtering proxy.

### 13. Secrets & Credential Management (`Priority: Critical`)
- **Existing Implementation:** `DISCORD_WEBHOOK_URL` via GitHub Actions secret; hardcoded `AWS_ACCESS_KEY_ID="test"` / `AWS_SECRET_ACCESS_KEY="test"` defaults in `app/aws_service.py:44-45` and `docker-compose.demo.yml:36-37`.
- **Missing Capabilities:** KMS/Vault envelope encryption for project/environment secrets, short-lived OIDC cloud credentials, automatic log/artifact secret scrubbing, secret access audit logs, key rotation.
- **Technical Risks:** Credential fallback masks misconfiguration; user build scripts printing `env` can leak secrets into logs/artifacts without scrubbing.
- **Recommended Improvements:** Fail fast when production credentials are missing, use IAM Roles / OIDC instead of static AWS keys, build KMS-backed secret storage, and run streaming log redaction on workers.

### 14. Frontend Architecture & UI/UX (`Priority: Medium`)
- **Existing Implementation:** Clean vanilla HTML/CSS/JS dashboard (`app/dashboard/`).
- **Missing Capabilities:** Error banners & retry UX (`Promise.allSettled` silently drops errors into `console.warn`), mobile navigation menu (`nav { display: none; }` at `<=760px`), WCAG AA typography/contrast (`9px`–`10px` fonts and `#606c74` footer fail readability/contrast), live artifact/notification/log/finding triage views.
- **Technical Risks:** Users see perpetual `"Loading"` states when GitHub API rate limits hit; mobile users lose navigation; dashboard diverges from backend capabilities.
- **Recommended Improvements:** Surface visible per-panel error/retry states, fix typography/contrast/mobile nav, reconnect live backend APIs, and adopt a component framework (or structured TypeScript SPA) once multi-page workflows are introduced.

### 15. Performance & Scalability (`Priority: High`)
- **Existing Implementation:** Single Uvicorn worker, synchronous boto3 calls, 3x redundant Trivy invocations in CI.
- **Missing Capabilities:** Async/pooled I/O, build & vulnerability DB caching, horizontal API scaling, autoscaled worker pools, DB connection pooling (PgBouncer), CDN caching for static assets.
- **Technical Risks:** N+1 S3 queries and per-request boto3 client construction saturate CPU/latency under even modest concurrency; 3x Trivy scans triple CI scan duration.
- **Recommended Improvements:** Deduplicate Trivy to 1 scan + format conversion, move metadata queries to indexed Postgres, pool clients, and configure HPA/KEDA autoscaling for API and workers.

### 16. Observability & Monitoring (`Priority: High`)
- **Existing Implementation:** Basic Python stdout logging in `app/main.py:13-53`.
- **Missing Capabilities:** Structured JSON logs with correlation/trace IDs, Prometheus metrics (API latency/error rate, queue depth, worker utilization, gate pass/fail rates), OpenTelemetry distributed tracing, readiness vs liveness probes, alerting runbooks.
- **Technical Risks:** Production failures, queue backlogs, or scanner timeouts go undetected until users report them; root-cause debugging across API/queue/worker is blind.
- **Recommended Improvements:** Instrument FastAPI and workers with OpenTelemetry + Prometheus metrics + JSON structured logging, expose `/healthz` (liveness) and `/readyz` (dependency readiness), and define SLO alerts.

### 17. Error Handling & Recovery (`Priority: High`)
- **Existing Implementation:** Basic `try/except AwsServiceError` returning HTTP `503` with raw exception text (`app/main.py:89-93`).
- **Missing Capabilities:** Sanitized external error responses (preventing internal info disclosure), retry/backoff on transient network/Discord/AWS failures, dead-letter queues, worker crash lease recovery, database transaction rollback safety.
- **Technical Risks:** Internal infrastructure details leak in `503` responses; transient Discord/S3 glitches fail pipelines or lose events permanently.
- **Recommended Improvements:** Return opaque correlation IDs in error responses, add exponential backoff retries for external HTTP/SDK calls, and implement DLQs + worker heartbeats.

### 18. Testing & Quality Assurance (`Priority: High`)
- **Existing Implementation:** 12 pytest tests (`app/test_main.py`, `app/test_pipeline_result.py`) achieving 76% line coverage on `app/` (only 36% on `app/aws_service.py` because all AWS methods are monkeypatched); `flake8` lint passes.
- **Missing Capabilities:** Unit tests for `report.py`, `scripts/verify_localstack.py`, `aws_service.py` internals, edge-case adversarial scanner inputs; integration tests against real Postgres/LocalStack; Playwright E2E/responsive/a11y tests; security/isolation/load tests.
- **Technical Risks:** Critical bugs (fail-open gate, substring bypass, broken Stage 18, broken Ansible pull) shipped undetected despite green CI.
- **Recommended Improvements:** Implement the full testing pyramid defined in `docs/DEVELOPMENT_ROADMAP.md` (Section 3), raising coverage and adding fail-closed, security, and E2E gates.

### 19. Application & Infrastructure Security (`Priority: Critical`)
- **Existing Implementation:** Non-root app container (`USER appuser`), `X-Content-Type-Options` & `Referrer-Policy` on Vercel only, `Path(filename).name` sanitization.
- **Missing Capabilities:** Eliminating GHA expression injection (`.github/workflows/ci.yml:45-47`) and Jenkins shell injection (`Jenkinsfile:151-199`), SHA-pinning GHA actions, digest-pinning Docker base images, HTTPS/TLS + security headers (`CSP`, `HSTS`, `X-Frame-Options`) in Nginx/FastAPI, removing 95 MB `jenkins.war` & 2,999 `.venv` files from Git, checksum verification in `scripts/install-tools.ps1`.
- **Technical Risks:** Arbitrary code execution on CI runners via crafted workflow inputs, supply-chain compromise via mutable tags, MITM on HTTP-only proxy, XSS/clickjacking without CSP/frame headers.
- **Recommended Improvements:** Pass all GHA inputs via `env:`, validate/allowlist `IMAGE_TAG` regex (`^[a-zA-Z0-9._-]+$`), SHA-pin actions & images, add TLS + full security headers, purge binaries from Git history.

### 20. Documentation & Developer Experience (`Priority: Medium`)
- **Existing Implementation:** Comprehensive `README.md`, `docs/ARCHITECTURE.md`, `docs/RECRUITER_GUIDE.md`, `docs/DISCORD_SETUP.md`, `proof/README.md`.
- **Missing Capabilities:** Cross-platform developer setup (scripts are Windows `.ps1`-only), accurate sync between README and code, `.env.example`, OpenAPI schema annotations, contribution/security disclosure policies (`SECURITY.md`).
- **Technical Risks:** New developers fail onboarding on macOS/Linux; 114 MiB git repo slows clones; README misleads operators about dashboard upload behavior.
- **Recommended Improvements:** Clean Git index (`.venv`, `jenkins.war`, `.pyc`), add `Makefile`/cross-platform scripts, `.env.example`, and keep docs validated in CI.

### 21. Deployment & CI/CD Infrastructure (`Priority: High`)
- **Existing Implementation:** Simulated `terraform/main.tf` (`terraform_data` only), broken `ansible/deploy.yml`, manual Vercel CLI deploy (`npx vercel --cwd app/dashboard`).
- **Missing Capabilities:** Real cloud Terraform modules (VPC, managed Postgres, S3 with KMS/block-public-access, IAM least-privilege roles, EKS/ECS/container cluster, remote state with locking), automated staging + production CD pipelines for SentinelCI itself.
- **Technical Risks:** SentinelCI cannot be deployed reproducibly to any real cloud environment today.
- **Recommended Improvements:** Separate demo Terraform from real cloud IaC modules (with remote state + OIDC deploy), fix Ansible or replace with Helm/container orchestration, and automate SentinelCI's own staging/prod deploys.

### 22. Privacy & Compliance Considerations (`Priority: Medium`)
- **Existing Implementation:** None.
- **Missing Capabilities:** Immutable audit logging (who triggered/approved/waived/accessed what), data retention & right-to-erasure policies, encryption at rest and in transit verification, PII scrubbing from build logs, compliance mapping (SOC 2 / ISO 27001 / SLSA).
- **Technical Risks:** Enterprise teams cannot adopt SentinelCI without auditable retention, access logs, and data protection controls.
- **Recommended Improvements:** Add append-only `audit_logs`, configurable artifact/log retention policies, TLS 1.3 + KMS encryption everywhere, and documented privacy/security controls.

---

## 3. Deep-Dive: Security Risks of Executing User-Controlled Code

A CI/CD platform is, by definition, **Remote Code Execution as a Service**. Below are the 12 mandatory security risk classes evaluated against SentinelCI:

| # | Risk Class | Current Exposure in SentinelCI | Severity | Concrete Technical Mitigation Required |
|---|---|---|---|---|
| 1 | **Arbitrary Code Execution (ACE)** | **Verified Present:** `.github/workflows/ci.yml:45-47` interpolates `${{ github.event.inputs.image_tag }}` directly into bash; `Jenkinsfile` interpolates `params.IMAGE_TAG` directly into `sh`/`bat`. | **Critical** | Always pass untrusted inputs through `env:` variables; strictly validate inputs against allowlist regexes (`^[a-zA-Z0-9._-]{1,64}$`); treat all repo code/configs as untrusted. |
| 2 | **Container Escape** | **Future Blocker:** No sandboxed runner exists yet; naive Docker-in-Docker or mounting `/var/run/docker.sock` gives trivial root escape. | **Critical** | Never mount Docker socket into job containers; run jobs in Firecracker microVMs, Kata Containers, or gVisor with `--cap-drop=ALL`, `no-new-privileges`, seccomp, and rootless BuildKit/Kaniko for image builds. |
| 3 | **Privilege Escalation** | `Dockerfile.proxy` (Nginx) runs as root; local Jenkins runs with developer user privileges on host; `ansible/deploy.yml` runs with `become: true`. | **High** | Enforce non-root UIDs everywhere (`runAsNonRoot: true`, `allowPrivilegeEscalation: false`, read-only rootfs); least-privilege IAM roles per component. |
| 4 | **Cross-Project Data Leakage** | **Verified Present:** Single S3 bucket/prefix, single SQS queue, unauthenticated `/api/artifacts` and `/api/notifications` expose all uploads globally. | **Critical** | Tenant/project-scoped DB queries (with RLS), per-project S3 prefixes + IAM/presigned URL authorization, isolated per-project build caches, ephemeral wiped disks per job. |
| 5 | **Insecure Webhook Validation** | **Missing:** No inbound Git webhook receiver exists yet. | **Critical** (once added) | Verify `X-Hub-Signature-256` with constant-time `hmac.compare_digest` over raw request body; reject missing/invalid signatures with `401`; deduplicate `X-GitHub-Delivery` IDs to stop replay attacks. |
| 6 | **Exposed Credentials** | **Verified Present:** Hardcoded `test`/`test` AWS credentials in `app/aws_service.py` & `docker-compose.demo.yml`; no log redaction; `DISCORD_WEBHOOK_URL` has no validation. | **Critical** | Remove hardcoded defaults outside explicit `ENV=local`; use KMS/Vault + OIDC short-lived tokens; mask all secret values (raw, base64, URL-encoded) in streaming worker logs; never expose secrets to untrusted fork PRs. |
| 7 | **Insecure Artifact Handling** | **Verified Present:** `app/main.py` reads unbounded upload bytes; no checksums/signing; `Path(filename).name` on Linux doesn't strip Windows `\` separators; `StaticFiles` mounts entire `app/dashboard/` directory. | **High** | Enforce strict max upload size & streaming SHA-256 hashing; sanitize filenames to strict `[a-zA-Z0-9._-]`; serve untrusted artifacts from separate sandboxed domain with `Content-Disposition: attachment`; sign images/SBOMs with Cosign. |
| 8 | **Dependency & Supply-Chain Attacks** | **Verified Present:** Floating action tags (`@v6`), floating Docker tags (`python:3.11-slim`), unpinned `requests>=2.32.3`, unverified `jenkins.war` download in `install-tools.ps1`, 95 MB binary in Git. | **High** | Pin GHA actions to full 40-char commit SHAs; pin Docker images by `@sha256` digest; enforce hash-locked Python dependencies; verify SHA-256 on downloaded binaries; generate SLSA provenance & SBOMs. |
| 9 | **Resource Exhaustion & DoS** | **Verified Present:** Unbounded `file_object.read()` in `app/aws_service.py:77`; no API rate limiting; no job CPU/RAM/disk/PID/timeout caps; SQS messages never deleted. | **High** | Enforce Nginx + FastAPI body limits (e.g., 10 MB), API rate limits, per-job cgroups (CPU, RAM, PIDs, ephemeral disk, wall-clock timeout), and queue concurrency caps per tenant. |
| 10 | **Insufficient Tenant Isolation** | **Verified Present:** No tenant model exists. | **Critical** | Dedicated ephemeral sandbox per job execution (no runner reuse across tenants/projects), isolated network namespaces, tenant-scoped secrets/caches/artifacts, automated cross-tenant isolation tests. |
| 11 | **Insecure Runner Communication** | **Missing:** No worker control-plane protocol yet; Nginx proxy is HTTP-only (`listen 80`). | **Critical** | Require TLS 1.3 everywhere; authenticate workers with mutual TLS (mTLS) or short-lived job-scoped JWTs; workers only *pull* jobs (never open inbound ports on workers). |
| 12 | **Inadequate Access Control** | **Verified Present:** Zero authentication/authorization on all API endpoints; wildcard CORS `*`. | **Critical** | Deny-by-default AuthN middleware; explicit RBAC permission checks on every route and resource ID; strict CORS origin allowlist; audit log every privileged action. |

---

## 4. Risk Prioritization Roadmap Summary

| Priority Tier | Action Window | Must-Fix Items Before Accepting Any External Users |
|---|---|---|
| **P0 — Critical Blockers** | Milestones 0, 1, 2, 4, 5, 6 | Purge Git bloat (`.venv`, `jenkins.war`); fix fail-open security gate, substring bypass, & GHA/Jenkins command injection; introduce PostgreSQL schema; build AuthN/RBAC + tenant isolation; implement KMS secrets + log redaction; build HMAC-verified GitHub App webhooks; execute user builds exclusively inside ephemeral isolated sandboxes (microVM/gVisor). |
| **P1 — High Operational Gaps** | Milestones 2, 3, 4, 8, 9, 10 | Consolidate scoring into one shared library; expand DevSecOps scanners (Trivy OS+lib+IaC+SBOM, Semgrep SAST, Gitleaks); fix S3/SQS scalability & pagination; replace mocked Terraform & broken Ansible with real IaC; add structured logging, Prometheus/OTel metrics, health/readiness probes, and comprehensive automated + security test suites. |
| **P2 — Medium UX & Governance** | Milestones 7, 10 | Reconnect live API-driven dashboard with error/retry states, log viewer, finding triage/waivers, WCAG AA contrast/typography & mobile nav; add audit trails, data retention policies, and incident response runbooks. |
| **P3 — Low / Post-v1** | Post-Launch | Multi-provider Git (GitLab/Bitbucket), AI-assisted remediation suggestions, progressive GitOps rollouts, self-hosted enterprise BYO-runner fleet UI. |

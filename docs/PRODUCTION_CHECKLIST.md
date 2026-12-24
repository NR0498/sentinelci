# SentinelCI — Production Launch Readiness Checklist

**Status Legend:** `[x]` Verified complete in audited codebase | `[ ]` Required before production launch  
**Current Launch Verdict:** **DO NOT LAUNCH** — Critical blockers remain across CI/CD execution, security isolation, authentication, persistence, and scanner integrity.

> Every checkbox below requires **objective, archived verification evidence** (CI run URL, test log, scan report, or drill record) before being marked `[x]`.

---

## 1. Product Functionality
- [ ] Core domain workflows implemented end-to-end: Organization -> Project -> Git Repo Connection -> Pipeline Config -> Trigger -> Logs -> Findings -> Waiver -> Re-run.
- [ ] All hardcoded single-repo constants (`NR0498/sentinelci`) and placeholder stubs (`GET /users/{user_id}`) removed.
- [ ] Static portfolio snapshots (`data/latest.json`, `data/history.json`) replaced by live database-backed APIs in production mode.
- [ ] Versioned `.sentinelci.yml` schema documented, validated, and tested with clear user-facing error messages.
- [ ] Release gate decisions, security scores, and coverage metrics match identically across CLI, API, dashboard, GitHub Checks, and notifications.
- [ ] README, API docs (OpenAPI), and `SECURITY.md` accurately reflect production behavior with zero outdated claims.

## 2. CI/CD Engine
- [ ] Control-plane DAG orchestrator handles parallel jobs, `needs:` dependencies, timeouts, retries, and cooperative/forced cancellation.
- [ ] Durable job queue uses consumer acknowledgment (`ACK`), exponential retry backoff, and a monitored Dead-Letter Queue (DLQ).
- [ ] Worker heartbeat and lease expiration automatically recover or cleanly fail jobs when a worker crashes (`SIGKILL`).
- [ ] Per-organization and per-project concurrency quotas enforced to prevent noisy-neighbor starvation.
- [ ] Build caching is strictly partitioned by `(organization_id, project_id, trust_scope)` so untrusted fork PRs cannot poison protected branch caches.
- [ ] Environment deployment gates (branch restrictions + authorized manual approval) verified before production deploys.
- [ ] CI Stage 18 (`verify_localstack.py` / smoke deployment) fixed and passing on clean runners.

## 3. Security Scanning & DevSecOps
- [x] **Fail-closed security gate verified:** Missing scanner files, malformed JSON, scanner crashes, failed lint, or failed unit tests ALWAYS fail the release gate (verified in unit tests via `sentinelci_core/gate.py` & `scripts/build_pipeline_result.py`).
- [x] Artifact analyzer substring bypass (`"follow"`/`"below"`/`"workflow"` matching `"low"`) and negative-number bypass fixed and regression-tested (`app/artifact_analysis.py`, `app/test_main.py`).
- [x] Single shared `sentinelci_core` scoring/normalization library used everywhere (eliminating `report.py` vs `build_pipeline_result.py` score drift; verified `90/100` parity across all 3 entrypoints).
- [x] Canonical advisory alias deduplication (`CVE` <-> `GHSA` <-> `PYSEC`) prevents double-counting; real CVSS/explicit severity preserved without blindly defaulting `pip-audit` to `HIGH`.
- [ ] Multi-layer scanner coverage active: SAST (Semgrep), Secrets (Gitleaks), Container OS+Library (Trivy `os,library`), IaC (`trivy config`), Multi-language SCA.
- [ ] Trivy runs once per target (no 3x redundant scans) and reports unfixed CVEs transparently without silently hiding them.
- [ ] CycloneDX SBOM generated for every built image, linked to `@sha256` digest, and archived with SHA-256 checksums.
- [ ] Container images and SBOM attestations signed with Cosign and verified prior to deployment.
- [ ] Waiver workflow requires authorized role, written justification, mandatory expiry (`<=90d`), and auto-re-blocks upon expiration.

## 4. Authentication, Authorization & Secrets
- [ ] Deny-by-default authentication (OIDC / GitHub OAuth + hashed scoped API keys) enforced on all non-public routes.
- [ ] Role-Based Access Control (`owner`, `admin`, `maintainer`, `developer`, `viewer`) enforced on every endpoint and resource ID.
- [ ] Multi-tenant isolation verified via automated cross-org IDOR test suite (`100%` `403`/`404`) and PostgreSQL Row-Level Security.
- [ ] Inbound Git webhooks verified via constant-time `HMAC-SHA256` (`X-Hub-Signature-256`) and deduplicated via `X-GitHub-Delivery`.
- [x] All hardcoded default credentials (`AWS_ACCESS_KEY_ID="test"`, `AWS_SECRET_ACCESS_KEY="test"`) removed outside explicit `APP_ENV=local`; startup fails fast if prod storage config/credentials are missing or insecure (`app/services/storage_service.py`).
- [ ] Project/environment secrets encrypted at rest via KMS/Vault envelope encryption (`AES-256-GCM`) and write-only via API.
- [ ] Untrusted fork PR runs receive **zero** repository/environment secrets.
- [ ] Worker log scrubber redacts raw, Base64, URL-encoded, and JSON-escaped secrets before log transmission (`0` leaked bytes verified).
- [ ] Outbound notification webhooks (Discord/Slack/custom) enforce HTTPS-only and reject private/loopback/link-local IPs (anti-SSRF).

## 5. Infrastructure & Network Security
- [x] Git repository index cleaned of tracked `.venv/` (2,999 files), `.pyc` files, and `tools/jenkins/jenkins.war` (95.49 MB) (optional history rewrite still needed if purging past commits).
- [x] GitHub Actions expression injection (`image_tag`) and Jenkins shell injection completely eliminated (`env:` + strict regex allowlist).
- [ ] All GitHub Actions pinned to immutable 40-char commit SHAs; all Docker base images pinned by `@sha256:` digest; all Python dependencies hash-locked.
- [ ] Application `Dockerfile` is multi-stage, runs non-root (`USER appuser`), excludes dev/test packages (`pytest`, `flake8`) and test files, and includes a `HEALTHCHECK`.
- [ ] Reverse proxy runs unprivileged (non-root), enforces TLS 1.3 + HSTS, strict `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and explicit `client_max_body_size`.
- [ ] Wildcard CORS (`allow_origins=["*"]`) replaced with explicit origin allowlist; API rate limiting (`429`) active at ingress and application layer.
- [ ] Production cloud infrastructure provisioned via real Terraform modules (replacing mocked `terraform_data`) with encrypted remote state, state locking, private DB/worker subnets, and least-privilege IAM roles.
- [x] External error responses sanitized on `/readyz` and storage `503` handlers to return opaque correlation IDs (no raw botocore errors, ARNs, or internal endpoints).

## 6. Execution Isolation (User Code Sandboxing)
- [ ] Pull-only worker architecture authenticated via mTLS or short-lived job-scoped JWTs (zero inbound ports on workers).
- [ ] Every user job runs in a fresh, ephemeral microVM (Firecracker/Kata) or gVisor (`runsc`) sandbox destroyed immediately upon completion.
- [ ] Zero `/var/run/docker.sock` mounting anywhere; container builds use rootless BuildKit or Kaniko.
- [ ] Strict container hardening applied: non-root UID, `cap_drop=ALL`, `no-new-privileges`, read-only rootfs, custom seccomp profile.
- [ ] Per-job cgroup quotas enforced and tested: CPU, RAM, PIDs (fork-bomb protection), ephemeral disk, and hard wall-clock timeout.
- [ ] Egress proxy / NetworkPolicy blocks sandbox access to cloud IMDS (`169.254.169.254`), RFC1918 control-plane/DB subnets, and internal cluster APIs.

## 7. Database & Storage Integrity
- [ ] PostgreSQL deployed in Multi-AZ / HA configuration with TLS-enforced connections and connection pooling (PgBouncer / tuned async pool).
- [x] All schema changes managed via reviewed Alembic migrations (`0001_initial_schema`: `upgrade` & `downgrade` round-trip verified + Postgres DDL/FK-index verified in CI & pytest).
- [x] Artifact uploads streamed with strict size caps (`413` on overflow), SHA-256 verification, and PostgreSQL metadata indexing (0 N+1 `head_object` calls; verified 55-artifact pagination).
- [ ] Object storage buckets block all public access, enable SSE-KMS encryption at rest, and enforce lifecycle retention rules.
- [ ] Automated daily backups + Point-in-Time Recovery (PITR) configured and verified via a timed staging restore drill (`RPO <= 5m`, `RTO <= 30m`).
- [ ] Append-only `audit_logs` table captures all authentication, RBAC, secret, policy, waiver, and deployment actions.

## 8. Frontend & User Experience
- [ ] Every dashboard view handles loading skeletons, empty states, and API errors visibly with working Retry controls (zero silent console-only failures).
- [ ] Responsive layout verified at `375px`, `768px`, and `1440px` with working mobile navigation drawer (`<=760px`).
- [ ] WCAG 2.1 AA accessibility verified (`axe-core`: 0 critical/serious issues; body text `>=14px`, meta `>=12px`, contrast `>=4.5:1`, full keyboard navigation).
- [ ] Live SSE step logs, interactive DAG graph, findings triage/waiver workflow, and write-only secrets UI verified end-to-end.

## 9. Testing & Quality Assurance
- [x] Baseline Python linter (`flake8`) passes with 0 errors across `app`, `sentinelci_core`, `report.py`, and `scripts/` (verified 2026-12-24).
- [x] Baseline unit & API integration test suite (`35/35` pytest tests, 88% coverage across `app` + `sentinelci_core`) passes locally (verified 2026-12-24; live Postgres/LocalStack, E2E, and security suites remain).
- [ ] Line & branch test coverage `>=85%` across `sentinelci_core/`, `app/`, and `worker/` (including real Postgres, Redis, and LocalStack integration tests).
- [ ] Scanner accuracy benchmark suite passes (`100%` recall on seeded Critical/High SAST, SCA, Container, Secrets, and IaC fixtures; `0` alias double-counts).
- [ ] Full Playwright E2E suite passes across 5 consecutive CI runs.
- [ ] Automated security validation suite passes (IDOR, webhook HMAC/replay, sandbox escape, IMDS SSRF, fork/memory bomb, log redaction).
- [ ] 2-hour concurrency soak test (`50` concurrent runs, `100 RPS` API) passes with p95 `<250ms`, `<0.1%` error rate, and zero memory leaks.
- [ ] Independent security review / penetration test completed with `0` open Critical or High findings.

## 10. Observability & Alerting
- [ ] Structured JSON logging with `request_id`, `trace_id`, `org_id`, and `run_id` shipped to centralized log aggregation.
- [ ] OpenTelemetry distributed traces span API -> Queue -> Worker -> DB/S3.
- [ ] Prometheus metrics exposed (internal-only) for API golden signals, queue depth, worker utilization, gate outcomes, and scanner error rates.
- [ ] Distinct `/healthz` (liveness) and `/readyz` (dependency readiness) probes configured in orchestration manifests.
- [ ] Actionable alerts configured and tested (API 5xx >1%, queue lag >5m, worker fleet down, DB connection exhaustion, scanner failure spike).

## 11. Deployment & Release Engineering
- [ ] Separate `staging` and `production` environments with zero shared credentials, databases, or S3 buckets.
- [ ] Automated self-CD pipeline builds signed images, deploys to staging, runs smoke + E2E tests, and requires approval before production rollout.
- [ ] Zero-downtime rolling or blue-green deployment verified under live traffic (`0` dropped requests) with automated health-based rollback.
- [ ] Broken `ansible/deploy.yml` default image references and missing env vars fixed or retired in favor of tested Helm charts.

## 12. Operations, Governance & Incident Response
- [ ] Written, tested operational runbooks exist (`docs/RUNBOOKS.md`) for: worker outage, queue backlog, DB failover/restore, key/secret rotation, and abusive tenant suspension.
- [ ] Data retention and tenant offboarding/deletion procedures implemented and tested.
- [ ] On-call rotation / escalation contacts, vulnerability disclosure process (`SECURITY.md`), and status page ready.
- [ ] Controlled private beta completed cleanly before opening general user registration.

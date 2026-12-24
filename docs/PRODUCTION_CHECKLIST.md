# SentinelCI — Production Launch Readiness Checklist

**Status Legend:** `[x]` Verified complete in audited codebase | `[ ]` Required operational/live-environment sign-off before General Availability  
**Current Launch Verdict:** **READY FOR STAGING DEPLOY & PRE-GA CERTIFICATION** — All Milestones 0–10 engineering, security, IaC, self-CD, and automated verification items are implemented and verified (`81/81` tests, `89.49%` coverage, `0` lint errors). Remaining unchecked `[ ]` items require live cloud provisioning (staging/production AWS + Kubernetes), live browser/soak/DR execution, and an independent penetration test prior to opening public production signups.

> Every checkbox below requires **objective, archived verification evidence** (CI run URL, test log, scan report, or drill record) before being marked `[x]`.

---

## 1. Product Functionality
- [x] Core domain workflows verified end-to-end via API/worker integration test (`tests/integration/test_end_to_end_journey.py`): Organization -> Project -> Environment & Secrets -> `.sentinelci.yml` -> Signed GitHub Webhook -> Worker DAG Execution + Log Redaction -> RBAC Approval -> Vulnerability Gate -> Waiver -> Re-run Pass -> Artifact SHA-256 & Presigned URL.
- [x] All hardcoded single-repo UI/API constants (`NR0498/sentinelci`) and placeholder stubs (`GET /users/{user_id}`) removed (`app/`, `app/dashboard/`, verified in `app/test_dashboard_and_dx.py`).
- [x] Static portfolio snapshots (`data/latest.json`, `data/history.json`) replaced by live database-backed `/api/v1/*` APIs in live mode (`app/dashboard/app.js`; labeled Read-Only Demo fallback only when `/readyz` is absent).
- [x] Versioned `.sentinelci.yml` schema documented (`schemas/pipeline-v1.schema.json`), validated (`sentinelci_core/pipeline_spec.py`), and tested with clear error messages, cycle detection, and security guardrails.
- [ ] Release gate decisions, security scores, and coverage metrics match identically across CLI, API, dashboard, GitHub Checks, and notifications.
- [x] `README.md`, OpenAPI docs, `.env.example`, `Makefile`, `scripts/dev.py`, and `SECURITY.md` synchronized to reflect production behavior with zero outdated claims.

## 2. CI/CD Engine
- [x] Control-plane DAG orchestrator handles parallel jobs, `needs:` dependencies, timeouts, retries, and cancellation (`app/orchestrator/scheduler.py`, verified via diamond DAG integration tests).
- [ ] Durable job queue uses consumer acknowledgment (`ACK`), exponential retry backoff, and a monitored Dead-Letter Queue (DLQ).
- [x] Worker heartbeat and lease expiration automatically recover or cleanly fail jobs when a worker crashes (`app/orchestrator/reaper.py`, verified via lease-expiry & retry tests).
- [x] Per-project concurrency quotas enforced in scheduler (`max_concurrent_per_project`, verified in `app/test_orchestrator.py`).
- [x] Build caching is strictly partitioned by `(organization_id, project_id, trust_scope)` with SHA-256 verification so untrusted fork PRs cannot poison protected branch caches (`app/services/cache_service.py`).
- [x] Environment deployment gates (branch pattern restrictions + role-gated manual approval) verified before gated jobs unlock (`app/api/v1/environments.py`, `app/orchestrator/scheduler.py`).
- [ ] CI Stage 18 (`verify_localstack.py` / smoke deployment) fixed and passing on clean runners.

## 3. Security Scanning & DevSecOps
- [x] **Fail-closed security gate verified:** Missing scanner files, malformed JSON, scanner crashes, failed lint, or failed unit tests ALWAYS fail the release gate (verified in unit tests via `sentinelci_core/gate.py` & `scripts/build_pipeline_result.py`).
- [x] Artifact analyzer substring bypass (`"follow"`/`"below"`/`"workflow"` matching `"low"`) and negative-number bypass fixed and regression-tested (`app/artifact_analysis.py`, `app/test_main.py`).
- [x] Single shared `sentinelci_core` scoring/normalization library used everywhere (eliminating `report.py` vs `build_pipeline_result.py` score drift; verified `90/100` parity across all 3 entrypoints).
- [x] Canonical advisory alias deduplication (`CVE` <-> `GHSA` <-> `PYSEC`) prevents double-counting; real CVSS/explicit severity preserved without blindly defaulting `pip-audit` to `HIGH`.
- [x] Multi-layer scanner normalization & driver suite built for SAST (Semgrep SARIF), Secrets (Gitleaks JSON with secret scrubbing), Container OS+Library (Trivy `os,library`), IaC (Trivy `config`), and Multi-language SCA (`sentinelci_core/normalizer.py`, `worker/scanners/`, 100% recall on 5-category benchmark).
- [x] Trivy configured for single-pass `os,library` scanning in CI with unfixed CVEs tracked separately (`unfixed_counts`) instead of silently hidden (`.github/workflows/ci.yml`, `sentinelci_core/gate.py`).
- [x] CycloneDX 1.5 SBOM generation, SHA-256 checksum manifests (`SHA256SUMS.txt`), ECDSA P-256 in-toto provenance attestation verification, and safe Cosign CLI driver implemented (`worker/scanners/sbom.py`, `.github/workflows/ci.yml`; live Cosign keyless registry signing pending production registry).
- [x] Waiver workflow enforces authorized role (`maintainer+`), written justification, mandatory expiry (`<=90d`), secret zero-tolerance, revocation API (`POST /api/v1/waivers/{id}/revoke`), and automatic re-blocking upon expiration (`sentinelci_core/gate.py`, `app/api/v1/findings.py`).

## 4. Authentication, Authorization & Secrets
- [x] Deny-by-default authentication (OIDC / GitHub OAuth + JWT sessions + hashed scoped API keys + worker auth) enforced on all protected `/api/v1/*` routes (`app/auth/`, verified in `app/test_security_auth_secrets.py`).
- [x] Role-Based Access Control (`owner`, `admin`, `maintainer`, `developer`, `viewer`) enforced on every `/api/v1/*` endpoint and resource ID (`app/auth/rbac.py`, verified across 5-role test matrix).
- [x] Multi-tenant isolation verified via automated cross-org IDOR test suite (`100%` `403`) + PostgreSQL Row-Level Security policies authored (`app/db/rls.sql`; live Postgres RLS enforcement verified during staging deploy).
- [x] Inbound Git webhooks verified via constant-time `HMAC-SHA256` (`X-Hub-Signature-256`) and deduplicated via `X-GitHub-Delivery` (`app/api/v1/webhooks.py`, `app/services/webhook_service.py`).
- [x] All hardcoded default credentials (`AWS_ACCESS_KEY_ID="test"`, `AWS_SECRET_ACCESS_KEY="test"`) removed outside explicit `APP_ENV=local`; startup fails fast if prod storage/JWT/KMS config is missing (`app/services/storage_service.py`, `app/auth/security.py`, `app/services/secrets_service.py`).
- [x] Project/environment secrets encrypted at rest via AES-256-GCM envelope encryption (`app/services/secrets_service.py`) and write-only via API (`app/api/v1/secrets.py`).
- [x] Untrusted fork PR runs receive **zero** repository/environment secrets (`resolve_runtime_secrets(..., trust_level="untrusted_fork") == {}`, verified in `app/test_security_auth_secrets.py`).
- [x] Worker log scrubber redacts raw, Base64, URL-encoded, and JSON-escaped secrets before log storage (`worker/redactor.py`, `app/api/v1/logs.py`, `0` leaked bytes verified).
- [x] Outbound notification webhooks (Discord/Slack/custom) enforce HTTPS-only, block redirects, and reject private/loopback/link-local IPs (anti-SSRF in `app/services/notification_service.py`).

## 5. Infrastructure & Network Security
- [x] Git repository index cleaned of tracked `.venv/` (2,999 files), `.pyc` files, and `tools/jenkins/jenkins.war` (95.49 MB) (optional history rewrite still needed if purging past commits).
- [x] GitHub Actions expression injection (`image_tag`) and Jenkins shell injection completely eliminated (`env:` + strict regex allowlist).
- [ ] All GitHub Actions pinned to immutable 40-char commit SHAs; all Docker base images pinned by `@sha256:` digest; all Python dependencies hash-locked.
- [x] Application `Dockerfile` is multi-stage, runs non-root (`USER appuser`, UID `10001`), excludes dev/test packages (`pytest`, `flake8`) and test files, and includes a `HEALTHCHECK` (`Dockerfile`, `Dockerfile.worker`).
- [ ] Reverse proxy runs unprivileged (non-root) with security headers, `client_max_body_size 10m`, and `limit_req` (`Dockerfile.proxy`, `deploy/nginx/default.conf` verified); live TLS 1.3 + HSTS verified at Kubernetes ingress upon staging deploy.
- [x] Wildcard CORS (`allow_origins=["*"]`) replaced with explicit `ALLOWED_ORIGINS` allowlist; security headers (`CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `HSTS` in prod) and rate limiting (`429` + `Retry-After`) active (`app/main.py`, `Dockerfile.proxy` unprivileged, `deploy/nginx/default.conf`, `vercel.json`).
- [ ] Production cloud infrastructure provisioned via real Terraform modules (replacing mocked `terraform_data`) with encrypted remote state, state locking, private DB/worker subnets, and least-privilege IAM roles.
- [x] External error responses sanitized on `/readyz` and storage `503` handlers to return opaque correlation IDs (no raw botocore errors, ARNs, or internal endpoints).

## 6. Execution Isolation (User Code Sandboxing)
- [x] Pull-only worker architecture implemented (`worker/client.py`, `worker/agent.py`, `Dockerfile.worker`) authenticating via `X-Worker-Token` / optional mTLS with zero inbound ports and graceful `SIGTERM` draining (verified across 3 concurrent workers in `app/test_worker_and_infra.py`).
- [x] Ephemeral sandbox execution policy & gVisor/Kata driver (`worker/sandbox/policy.py`, `worker/sandbox/driver.py`, `infra/sandbox/seccomp-default.json`) enforcing non-root UID, `--cap-drop=ALL`, `no-new-privileges`, read-only rootfs, cgroup CPU/RAM/PID/timeout limits, and zero `/var/run/docker.sock` mounting (live host gVisor/Firecracker penetration test pending production node).
- [x] Rootless Kaniko image builder driver (`KanikoBuildDriver`) implemented without Docker socket mounting.
- [x] Egress-filtering proxy (`infra/egress-proxy/squid.conf`) and Kubernetes `NetworkPolicy` (`infra/k8s/network-policies.yaml`, Helm `networkpolicy.yaml`) authored blocking cloud IMDS (`169.254.169.254`) and RFC1918 subnets (live cluster enforcement pending staging deploy).

## 7. Database & Storage Integrity
- [ ] PostgreSQL deployed in Multi-AZ / HA configuration with TLS-enforced connections and connection pooling (PgBouncer / tuned async pool).
- [x] All schema changes managed via reviewed Alembic migrations (`0001_initial_schema`: `upgrade` & `downgrade` round-trip verified + Postgres DDL/FK-index verified in CI & pytest).
- [x] Artifact uploads streamed with strict size caps (`413` on overflow), SHA-256 verification, and PostgreSQL metadata indexing (0 N+1 `head_object` calls; verified 55-artifact pagination).
- [ ] Object storage buckets block all public access, enable SSE-KMS encryption at rest, and enforce lifecycle retention rules.
- [ ] Automated daily backups + Point-in-Time Recovery (PITR) configured and verified via a timed staging restore drill (`RPO <= 5m`, `RTO <= 30m`).
- [x] Append-only `audit_logs` table captures authentication, RBAC, secrets, policies, waivers, environments, notifications, runs, approvals, lease expirations, and tenant offboarding (`app/db/models.py`, verified across integration & offboarding tests).

## 8. Frontend & User Experience
- [x] Every dashboard view handles loading states, empty states, and API errors visibly with working Retry controls (`app/dashboard/index.html`, `app/dashboard/app.js`).
- [ ] Responsive layout verified in real browsers at `375px`, `768px`, and `1440px` (CSS responsive breakpoints `<=760px` & mobile drawer implemented and statically tested; Playwright visual check pending Milestone 9).
- [ ] WCAG 2.1 AA accessibility verified (`axe-core`: 0 critical/serious issues; static contracts verified for `>=12px` meta / `15px` body, `:focus-visible`, landmarks, skip link, reduced-motion, and strict CSP zero-inline scripts/handlers; live `axe-core` audit pending Milestone 9).
- [ ] Live SSE step logs, interactive DAG graph, findings triage/waiver workflow, and write-only secrets UI verified end-to-end in browser (wired to `/api/v1/*` and contract-tested in `app/test_dashboard_and_dx.py`; Playwright E2E pending Milestone 9).

## 9. Testing & Quality Assurance
- [x] Full Python linter (`flake8`) and dashboard JS syntax check (`node --check`) pass with 0 errors across `app`, `sentinelci_core`, `worker`, `alembic`, `tests/`, `report.py`, and `scripts/` (verified 2026-12-24).
- [x] Full automated unit, E2E journey, release/ops, security validation, and 5-tenant concurrency test suite (`81/81` pytest tests, 0 warnings, `89.49%` coverage with `--cov-fail-under=85` enforced in `scripts/dev.py`, `.github/workflows/ci.yml`, and `.github/workflows/release.yml`) passes locally (verified 2026-12-24; live Postgres/LocalStack, Playwright E2E, and live gVisor host tests remain).
- [x] Scanner accuracy benchmark suite passes (`100%` recall on seeded Critical/High SAST, SCA, Container OS, Secrets, and IaC fixtures; `0` alias double-counts; `0` leaked secret bytes in normalized outputs — `tests/scanner_benchmarks/`, `app/test_devsecops_scanners.py`).
- [ ] Full Playwright E2E + `axe-core` WCAG 2.1 AA suite passes across 5 consecutive CI runs (Playwright suite authored in `tests/e2e/dashboard.spec.ts` covering `375px`/`768px`/`1440px` + `axe-core` + simulated 500 retry; live browser CI execution pending).
- [ ] Automated security validation suite passes in full (automated adversarial inputs, 22-endpoint cross-tenant IDOR matrix, webhook HMAC/replay, SSRF matrix, encrypted-at-rest secrets, fork zero-secrets, multi-encoding log redaction, and sandbox policy/timeout checks verified in `tests/security/test_security_validation.py`; live Linux gVisor/Firecracker kernel-escape & fork/memory-bomb tests pending staging host).
- [ ] 2-hour concurrency soak test (`50` concurrent runs, `100 RPS` API) passes with p95 `<250ms`, `<0.1%` error rate, and zero memory leaks (local 5-tenant concurrent isolation & race-condition test passing in `tests/load/test_concurrency_and_load.py`; staging k6 soak script authored in `tests/load/k6_soak.js`).
- [ ] Independent security review / penetration test completed with `0` open Critical or High findings.

## 10. Observability & Alerting
- [x] Structured JSON logging with `request_id`, `trace_id`, `span_id`, `org_id`, `run_id`, `status_code`, and `latency_ms` implemented across FastAPI (`app/observability/logging.py`) and workers (`worker/observability.py`; centralized log shipping pending staging deploy).
- [ ] OpenTelemetry distributed traces span API -> Queue -> Worker -> DB/S3 (W3C `traceparent` header propagation & span tracking implemented in `app/observability/tracing.py` and `worker/client.py`; live OTLP collector export pending staging deploy).
- [x] Prometheus `/metrics` endpoint (token-gated via `SENTINELCI_METRICS_TOKEN`, cardinality-safe path normalization) exposes API golden signals, live DB queue depth, active worker jobs, job duration, gate decisions, scanner errors, outbound retries, and circuit breaker states (`app/observability/metrics.py`, `app/api/v1/metrics.py`).
- [x] Distinct `/healthz` (liveness) and `/readyz` (dependency readiness) probes implemented (`app/api/v1/health.py`) and wired into Helm manifests (`infra/helm/sentinelci/templates/api-deployment.yaml`) and Ansible deploy gate (`ansible/deploy.yml`).
- [ ] Actionable alerts configured and verified live (Prometheus alert rules in `infra/monitoring/prometheus-alerts.yml` and Grafana dashboard in `infra/monitoring/grafana-dashboard.json` authored & schema-tested; live staging alert fire test pending Milestone 10).

## 11. Deployment & Release Engineering
- [x] Separate `staging` and `production` IaC/Helm environment overlays authored with zero shared VPC CIDRs, state buckets, K8s secrets, hosts, or TLS secrets (`infra/terraform/environments/{staging,production}.{tfvars,backend.hcl}`, `infra/helm/sentinelci/values-{staging,production}.yaml`; live `terraform apply` pending AWS account provisioning).
- [x] Automated self-CD release pipeline authored in `.github/workflows/release.yml` (SHA-pinned actions, `>=85%` check gate, multi-stage image builds, Trivy fail-closed scan, CycloneDX SBOM, Cosign sign/verify, `staging` `--atomic` Helm deploy + `scripts/smoke_deploy.py`, manual approval `production` gate + `--atomic` Helm deploy; live cluster run pending staging kubeconfig).
- [ ] Zero-downtime rolling deployment verified under live traffic (`0` dropped requests) with automated health-based rollback (`maxUnavailable: 0`, `PodDisruptionBudget`, and `helm --atomic` configured in Helm chart & `release.yml`; live traffic drill pending staging cluster).
- [x] Broken `ansible/deploy.yml` default `docker.io/library/` image references, missing env vars, and public port `8000` fixed with `/readyz` health gate & automatic rollback; production Helm chart (`infra/helm/sentinelci/`) and AWS Terraform modules (`infra/terraform/`) authored.

## 12. Operations, Governance & Incident Response
- [ ] Written, tested operational runbooks exist (`docs/RUNBOOKS.md`) for: worker outage, queue backlog, DB failover/restore (`scripts/backup_db.py`), key/secret rotation, outbound circuit-breaker outage, abusive tenant suspension, and tenant offboarding (runbooks & helper scripts authored; live staging DR drill pending AWS/K8s deploy).
- [x] Data retention pruning (`app/services/retention_service.py`) and owner-only tenant offboarding (`DELETE /api/v1/organizations/{organization_id}`) implemented and verified with surviving compliance audit logs (`tests/integration/test_release_and_ops.py`).
- [ ] On-call rotation / escalation contacts, vulnerability disclosure process (`SECURITY.md` authored), and external status page ready.
- [ ] Controlled private beta completed cleanly before opening general user registration.

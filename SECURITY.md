# Security Policy

## Supported Versions

Security fixes are maintained on the default development branch (`main`) and active
release branches.

| Version | Supported |
| --- | --- |
| Current `main` | Yes |
| Earlier snapshots / demo tags | No |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues,
discussions, or pull requests.

Instead:

1. Use GitHub Private Vulnerability Reporting (**Security** -> **Advisories** ->
   **Report a vulnerability**) on the repository, or contact the repository
   maintainers directly.
2. Include a clear description of the issue, affected files/endpoints,
   reproduction steps or minimal PoC, and potential impact.
3. Avoid accessing other tenants' data or performing denial-of-service attacks
   against hosted demo environments.

### Response Targets

- **Acknowledgement:** within 72 hours.
- **Triage & severity assessment:** within 7 days.
- **Remediation & advisory coordination:** prioritized according to CVSS/impact
  (Critical/High issues take immediate precedence).

## Security Architecture Highlights

SentinelCI is designed as a fail-closed CI/CD and DevSecOps control plane:

- **Deny-by-default authentication & RBAC:** All `/api/v1/*` operational endpoints
  enforce JWT or scoped SHA-256-hashed API tokens (`sci_...`) and 5-role
  organization/project RBAC (`owner`, `admin`, `maintainer`, `developer`, `viewer`),
  backed by PostgreSQL Row-Level Security policies (`app/db/rls.sql`).
- **Write-only secrets vault:** Project/environment secrets and notification
  webhook URLs are envelope-encrypted with AES-256-GCM bound to tenant AAD
  (`app/services/secrets_service.py`) and never returned in plaintext via API.
  Untrusted fork runs (`trust_level=untrusted_fork`) receive zero secrets.
- **Multi-encoding log redaction:** Worker output and live step log ingestion
  redact raw, Base64, URL-encoded, and hex-encoded secret values before storage
  (`worker/redactor.py`).
- **Fail-closed release gate:** Missing scanner evidence, unrated (`unknown`)
  advisories (when configured), or exposed secrets automatically block releases.
  Waivers are time-bound (1–90 days), audited, and revocable; exposed secrets
  cannot be waived.
- **Isolated execution plane:** Workers operate pull-only (`worker/agent.py`),
  support gVisor/Kata/seccomp/cgroup container isolation (`worker/sandbox/`),
  disallow privileged Docker-in-Docker builds (using rootless Kaniko), and
  enforce default-deny Kubernetes NetworkPolicies (`infra/k8s/network-policies.yaml`).
- **Hardened HTTP boundary:** Strict `ALLOWED_ORIGINS` CORS, sliding-window rate
  limiting, HMAC-SHA256 webhook verification with replay deduplication, SSRF-safe
  outbound webhook delivery, unprivileged Nginx (`:8080`), and strict
  `Content-Security-Policy` headers (zero inline scripts or handlers).

See [`docs/SECURITY_THREAT_MODEL.md`](docs/SECURITY_THREAT_MODEL.md) for the full
STRIDE threat model and residual risk tracking.

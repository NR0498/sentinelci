# SentinelCI Operational Runbooks

These runbooks cover incident triage, recovery procedures, and routine
maintenance for production SentinelCI deployments.

**Recovery Targets**
- **RPO (Recovery Point Objective):** `<= 5 minutes` (RDS Multi-AZ + continuous WAL PITR + scheduled `pg_dump` archives).
- **RTO (Recovery Time Objective):** `<= 30 minutes` (automated RDS failover or timed `pg_restore` + Helm rollout).

---

## 1. API 5xx Spike or Database Outage

**Trigger:** `SentinelCIApiHighErrorRate` (>1% 5xx for 5m) or `/readyz` returning `503`.

1. Check pod readiness & logs:
   ```bash
   kubectl get pods -l app.kubernetes.io/component=api
   kubectl logs -l app.kubernetes.io/component=api --tail=200 | jq 'select(.status_code >= 500 or .level == "ERROR")'
   ```
2. Probe `/healthz` vs `/readyz`:
   - `/healthz` failing -> process crash or OOMKilled (`kubectl describe pod`).
   - `/readyz` reporting `database: unavailable` -> inspect RDS health, connection pool limits (`DB_POOL_SIZE`, `DB_MAX_OVERFLOW`), and security groups.
   - `/readyz` reporting `storage: degraded` -> verify S3 IAM role / KMS permissions and VPC S3 endpoint.
3. Mitigate:
   - Roll back a bad release immediately: `helm rollback sentinelci <prev-rev>`.
   - If RDS primary failed, verify Multi-AZ failover completed and connections recovered via SQLAlchemy `pool_pre_ping`.

---

## 2. Pipeline Queue Backlog / Worker Outage

**Trigger:** `SentinelCIQueueBacklogHigh` (`sentinelci_queue_depth > 50`) or `SentinelCIWorkerFleetStalled`.

1. Inspect worker pods and HPA:
   ```bash
   kubectl get hpa sentinelci-worker-hpa
   kubectl get pods -l app.kubernetes.io/component=worker
   kubectl logs -l app.kubernetes.io/component=worker --tail=100
   ```
2. Check for orphaned leases from crashed workers and trigger lease reaping:
   ```bash
   curl -fsS -X POST https://<api-host>/api/v1/orchestrator/reap-leases \
     -H "X-Worker-Token: $SENTINELCI_WORKER_TOKEN"
   ```
3. Verify worker auth (`SENTINELCI_WORKER_TOKEN` or mTLS cert expiry) and `NetworkPolicy` egress to `sentinelci-api:8000`.
4. Scale worker replicas temporarily if legitimate traffic burst exceeds HPA max:
   ```bash
   kubectl scale deployment sentinelci-worker --replicas=10
   ```

---

## 3. Database Backup & Timed Restore Drill

**Schedule:** Automated RDS continuous PITR (35-day retention) plus daily encrypted `pg_dump` to KMS-encrypted S3 (`scripts/backup_db.py`).

### Manual Backup
```bash
python scripts/backup_db.py backup \
  --database-url "$DATABASE_URL" \
  --output-dir ./backups \
  --s3-bucket "$BACKUP_S3_BUCKET"
```

### Restore Drill (Staging Target)
1. Provision or select an isolated staging database (`STAGING_RESTORE_DB_URL`).
2. Verify SHA-256 checksum of the downloaded `.dump` archive against `.dump.sha256`.
3. Execute restore and record start/end wall-clock timestamps:
   ```bash
   python scripts/backup_db.py restore \
     --database-url "$STAGING_RESTORE_DB_URL" \
     --backup-file ./backups/sentinelci-<timestamp>.dump
   ```
4. Validate Alembic head and row counts (`alembic current`, `SELECT count(*) FROM pipeline_runs;`).
5. Record elapsed time (must be `<= 30 minutes`) in the operations log.

---

## 4. Key & Secret Rotation

### JWT Signing Secret (`SENTINELCI_JWT_SECRET`)
1. Generate a new 32-byte random hex key (`openssl rand -hex 32`).
2. Update Kubernetes secret `sentinelci-api-secrets` and perform a rolling restart (`kubectl rollout restart deployment/sentinelci-api`).
3. Note: Existing short-lived browser JWTs (60 min TTL) will require re-authentication; scoped `sci_...` API tokens remain valid (stored as SHA-256 hashes in DB).

### Worker Auth Token (`SENTINELCI_WORKER_TOKEN`)
1. Prefer mTLS client certificates (`SENTINELCI_WORKER_CERT`/`SENTINELCI_WORKER_KEY`) rotated via cert-manager.
2. When rotating `SENTINELCI_WORKER_TOKEN`, drain workers gracefully (`SIGTERM` triggers `WorkerAgent.request_drain()`), update both API and worker secrets, and roll pods.

### KMS Master Key (`SENTINELCI_KMS_MASTER_KEY` / AWS KMS CMK)
1. Enable automatic annual key rotation on the AWS KMS CMK.
2. Re-encrypt project `secrets` and `notification_channels` rows in a maintenance job updating `kms_key_id` and recording `secret.rotated` in `audit_logs`.

---

## 5. Outbound Integration Outage (GitHub / Webhooks)

**Trigger:** `SentinelCICircuitBreakerOpen` (`sentinelci_circuit_breaker_state == 1`).

1. Confirm upstream status (GitHub Status / Discord Status).
2. Circuit breakers automatically fail fast for 30s (`recovery_timeout_seconds`) and transition to `half_open` to probe recovery without blocking API workers or holding DB transactions open.
3. No restart is required; once the upstream returns `2xx`, the breaker returns to `closed` (`0`).

---

## 6. Abusive Tenant Suspension

**Trigger:** Repeated `429` bursts, crypto-mining / resource abuse alerts, or security policy violation.

1. Identify offending `organization_id` / `project_id` / `actor` via JSON logs (`request_id`, `org_id`) and `audit_logs`.
2. Disable active projects (`PATCH /api/v1/projects/{id}` with `{"is_active": false}`) and cancel in-flight runs (`POST /api/v1/runs/{run_id}/cancel`).
3. Revoke compromised user API tokens (`DELETE /api/v1/auth/tokens/{token_id}`) or set `users.is_active = false` in PostgreSQL to invalidate all JWTs and tokens immediately.
4. Preserve `audit_logs` and S3 step logs for forensic review.

---

## 7. Tenant Offboarding & Data Retention Pruning

1. **Tenant Offboarding (Owner-Only):** Execute `DELETE /api/v1/organizations/{organization_id}` as an organization `owner`. This cascades projects, runs, secrets, environments, and org-scoped API tokens while preserving an immutable `organization.offboarded` compliance record in `audit_logs`.
2. **Scheduled Retention Pruning:** Run `app.services.retention_service.prune_expired_records()` on a daily cron/job to delete expired cache entries, stale webhook deliveries (`>30d`), and ancient revoked/expired API tokens (`>90d`) without touching `audit_logs`.
3. **Post-Deploy Verification:** Run `python scripts/smoke_deploy.py --base-url <url> --require-https` after every staging or production rollout.

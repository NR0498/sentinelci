# SentinelCI Self-Testing & Deployment Guide

This guide gives you ready-to-run steps and repository resources to test **Option A (Vercel Interactive Showcase + Video Walkthrough)** and **Option B (Live Control Plane API + Database + Local/S3 Artifact Storage)** yourself.

---

## 1. Included Test Resources (Already in This Repository)

Use these files directly when uploading scan evidence or testing policy gates:

| Resource File | What It Tests | Expected Result |
|---|---|---|
| `demo/trivy-safe.json` | Clean Trivy container/SCA scan | `PASS` (Score `100`, `0` findings) |
| `demo/trivy-vulnerable.json` | Trivy scan with real CVE findings | `FAIL` (Policy gate blocks release) |
| `proof/test-artifacts/sample-security-report.txt` | Clean text security report | `PASS` (Score `100`) |
| `proof/test-artifacts/sample-failing-report.txt` | Failing text security report | `FAIL` (Score `36`) |
| `proof/test-artifacts/sample-scan-result.json` | Clean JSON security scan | `PASS` (Score `100`) |
| `scripts/seed_demo.py` | Idempotent demo workspace seeder | Seeds `demo@sentinelci.dev`, org `Acme Platform Security`, 2 projects (`sentinelci-api` passing + `payments-api` blocked across 5 scanner categories) |
| `render.yaml` | Option B one-click Render Blueprint | Web API + free managed PostgreSQL + auto-seed |
| `railway.toml` | Option B Railway Dockerfile deploy | FastAPI service + `/readyz` healthcheck |
| `fly.toml` | Option B Fly.io machine deploy | FastAPI service + HTTPS + auto-stop |

---

## 2. Testing Option A (Vercel Interactive Showcase & Video Walkthrough)

Live URL: `https://dashboard-sooty-six-33.vercel.app`

> Note: If Vercel Deployment Protection is enabled on your Vercel project, sign in with your Vercel account in the browser, or disable **Vercel Authentication** under **Vercel Dashboard -> Project Settings -> Deployment Protection** to make the link public for recruiters and reviewers.

### Step-by-step checks in the browser
1. **Switch projects (Pass vs. Fail-Closed Gate):**
   - In the left sidebar under **Project**, switch between **SentinelCI Control Plane** (`100/100`, passing gate, 6-run trend chart) and **Payments API (Blocked Gate Demo)** (`52/100`, failed gate with critical secret + high SAST/SCA + medium Container/IaC findings).
2. **Watch & Export the 25-Second Animated Architecture Video:**
   - Click **Watch walkthrough** in the header (or **How It Works** in the sidebar / switchboard tab bar).
   - Use **Play / Pause**, **Replay**, the timeline scrubber, **1.0x / 1.5x** speed toggle, or click any of the **5 chapter cards** to jump directly to a stage.
   - Click **Export .webm video** to record a full 25-second `.webm` video directly in your browser. Once finished, an HTML5 `<video controls>` player and a **Download .webm** button appear below the stage.
3. **Inspect DAG Pipelines & Redacted Logs:**
   - Open **Pipelines & Logs**, select a run, click a job/step card in the dependency DAG, and verify secret values are masked (`[REDACTED]`).
   - Submit **Trigger pipeline run** (try changing Trust Level to `Untrusted Fork PR` to see secret injection blocked).
4. **Test Findings & Time-Boxed Waivers:**
   - Open **Findings & Waivers** on **Payments API**, filter by severity or category (`SAST`, `SCA`, `Container`, `Secrets`, `IaC`).
   - Click **Approve Waiver** on a non-secret finding (e.g., SAST or SCA), enter a justification and expiry date, and confirm the finding status updates to `WAIVED`.
   - Notice secret findings (`GITLEAKS-*`) enforce zero-tolerance policy.
5. **Upload Real Sample Evidence Files:**
   - Open **Artifacts & Evidence**, click the file picker, select `demo/trivy-vulnerable.json` (or `demo/trivy-safe.json`), and click **Upload & Analyze**.
   - Confirm SHA-256 digest calculation and immediate `FAIL` / `PASS` verdict rendering.

---

## 3. Testing Option B Locally (Full FastAPI + SQLite/Postgres + Local Artifact Storage)

You do **not** need AWS or Docker to test the full Option B backend locally — `STORAGE_BACKEND=local` stores artifacts on disk with path-traversal protection and authenticated download streaming.

### A. Start Option B in PowerShell (Windows)

```powershell
$env:APP_ENV = "local"
$env:DATABASE_URL = "sqlite:///./option_b_demo.db"
$env:STORAGE_BACKEND = "local"
$env:LOCAL_STORAGE_DIR = "./.local-artifacts"
$env:SENTINELCI_AUTO_SEED_DEMO = "true"
$env:SENTINELCI_JWT_SECRET = "local-demo-jwt-secret-key-at-least-32-chars"
$env:SENTINELCI_KMS_MASTER_KEY = "local-demo-kms-master-key-at-least-32-chars"
$env:SENTINELCI_KMS_KEY_ID = "kms-v1"
$env:SENTINELCI_WORKER_TOKEN = "local-demo-worker-token-at-least-32-chars"

.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

### B. Test in Your Browser
1. Open `http://127.0.0.1:8000/dashboard`.
2. You will immediately see the interactive preview with a green **Control Plane Live** status indicator.
3. Click **Sign in** (bottom-left or top-right on mobile):
   - Leave **Control plane URL** blank (same host).
   - Enter work email: `demo@sentinelci.dev`
   - Enter display name: `Demo Maintainer`
   - Click **Sign in**.
4. You are now authenticated against the live FastAPI + database backend! Test:
   - Creating a new Organization (`+` button) or Project (`+` button).
   - Triggering a pipeline run under **Pipelines & Logs**.
   - Uploading `demo/trivy-vulnerable.json` under **Artifacts & Evidence** and clicking **Download** to stream the stored file back via `/api/v1/artifacts/{id}/content`.
   - Updating security policy thresholds (`Max critical`, `Max high`, `Min coverage`) or saving a write-only encrypted secret under **Project Settings** (the secret value is encrypted with AES-256-GCM and never returned again).

### C. Test via API (`curl` / PowerShell `Invoke-RestMethod`)

```powershell
# 1. Check health and readiness
Invoke-RestMethod http://127.0.0.1:8000/healthz
Invoke-RestMethod http://127.0.0.1:8000/readyz

# 2. Sign in as the auto-seeded demo user and capture the JWT
$auth = Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/v1/auth/register `
  -ContentType "application/json" `
  -Body '{"email":"demo@sentinelci.dev","display_name":"Demo Maintainer"}'
$headers = @{ Authorization = "Bearer $($auth.access_token)" }

# 3. List organizations and projects
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/v1/organizations -Headers $headers
$projects = (Invoke-RestMethod -Uri http://127.0.0.1:8000/api/v1/projects -Headers $headers).items
$projects | Format-Table slug, name, id

# 4. Inspect findings on the blocked project
$blockedId = ($projects | Where-Object { $_.slug -eq "payments-api" }).id
(Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/projects/$blockedId/findings" -Headers $headers).items |
  Format-Table category, severity, advisory_id, status
```

### D. Run the Automated Quality Suite Yourself

```powershell
.\.venv\Scripts\python.exe scripts/dev.py check
```

This runs `flake8` linting, `node --check app/dashboard/app.js`, and all 82 `pytest` unit/integration/security/load tests with an `>=85%` coverage gate.

---

## 4. Deploying Option B to the Cloud (Free / Starter Tier)

### Option B1: Render Blueprint (Recommended — 1-Click API + Managed Postgres)
1. Push this branch to your GitHub repository.
2. Go to [Render Dashboard](https://dashboard.render.com/) -> **New +** -> **Blueprint**.
3. Select your GitHub repository — Render automatically detects `render.yaml` and provisions:
   - `sentinelci-control-plane` (Docker web service with `/readyz` healthcheck, `STORAGE_BACKEND=local`, `SENTINELCI_AUTO_SEED_DEMO=true`, auto-generated `SENTINELCI_JWT_SECRET`, `SENTINELCI_KMS_MASTER_KEY`, `SENTINELCI_WORKER_TOKEN`, `SENTINELCI_METRICS_TOKEN`, and `SENTINELCI_KMS_KEY_ID=kms-v1`).
   - `sentinelci-postgres` (Managed PostgreSQL database auto-wired to `DATABASE_URL`).
4. Once deployed (e.g., `https://sentinelci-control-plane.onrender.com`), open:
   - Direct live app: `https://sentinelci-control-plane.onrender.com/dashboard`
   - Or connect your Vercel frontend to it via URL query param:
     `https://dashboard-sooty-six-33.vercel.app/?api=https://sentinelci-control-plane.onrender.com`
   - Or paste the Render URL into the **Control plane URL** field inside the **Sign in** dialog on Vercel.

### Option B2: Railway (`railway.toml`)
1. Go to [Railway](https://railway.app/) -> **New Project** -> **Deploy from GitHub repo**.
2. Add a **PostgreSQL** service in the same project (`DATABASE_URL` is auto-normalized to `postgresql+psycopg://` by `app/db/session.py`).
3. Set environment variables:
   - `APP_ENV=production`
   - `STORAGE_BACKEND=local`
   - `LOCAL_STORAGE_DIR=/tmp/sentinelci-storage`
   - `SENTINELCI_AUTO_SEED_DEMO=true`
   - `SENTINELCI_KMS_KEY_ID=kms-v1`
   - `SENTINELCI_JWT_SECRET=<32+ random chars>`
   - `SENTINELCI_KMS_MASTER_KEY=<32+ random chars>`
   - `SENTINELCI_WORKER_TOKEN=<32+ random chars>`
   - `ALLOWED_ORIGINS=https://dashboard-sooty-six-33.vercel.app`

### Option B3: Fly.io (`fly.toml`)
```bash
fly launch --copy-config --no-deploy
fly postgres create --name sentinelci-db
fly postgres attach sentinelci-db
fly secrets set \
  SENTINELCI_JWT_SECRET="$(openssl rand -hex 32)" \
  SENTINELCI_KMS_MASTER_KEY="$(openssl rand -hex 32)" \
  SENTINELCI_WORKER_TOKEN="$(openssl rand -hex 32)" \
  ALLOWED_ORIGINS="https://dashboard-sooty-six-33.vercel.app"
fly deploy
```

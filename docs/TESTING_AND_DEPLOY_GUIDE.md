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

## 4. Deploying Option B to the Cloud — 100% Free ($0/mo, No Blueprints, No Credit Card)

> **Why not Render Blueprints?** Render Blueprint sync (`render.yaml`) requires a paid plan. Every option below is **$0/month** with no Blueprints required.

### Option B1: Vercel Full-Stack FastAPI + Supabase + Clerk (Recommended — Already Live & $0 Forever!)
Your repo includes root `vercel.json` (`"framework": "fastapi"`, `"fluid": true`) and `.vercelignore`, so **the entire FastAPI backend + dashboard runs natively on Vercel's Free Hobby tier** — zero Render, zero credit card, zero CORS issues.

- **Already deployed live:** `https://sentinelci-control-plane.vercel.app/dashboard`
- **Health checks:** `/healthz`, `/readyz`, and `/api/v1/auth/config`
- **Sign in immediately** using the **Sign in** button in the top header bar (`demo@sentinelci.dev` auto-seeded on startup!).
- **Connect Supabase PostgreSQL + Clerk SSO (100% Free Tier):**
  1. Create a free project at **[Supabase](https://supabase.com/)** (or connect Supabase via Vercel Marketplace — Vercel automatically sets `POSTGRES_URL`, which `app/db/session.py` detects and normalizes for PgBouncer Transaction Pooler port `6543` with `sslmode=require` and `prepare_threshold=None`).
  2. Create a free application at **[Clerk](https://clerk.com/)** and copy `CLERK_PUBLISHABLE_KEY` (`pk_test_...` or `pk_live_...`) and `CLERK_SECRET_KEY`.
  3. In **Vercel Dashboard -> `sentinelci-control-plane` -> Settings -> Environment Variables**, add:
     - `DATABASE_URL` (or `POSTGRES_URL` / `SUPABASE_DB_URL`) = `<your Supabase Transaction Pooler postgresql:// connection string>`
     - `CLERK_PUBLISHABLE_KEY` = `<your Clerk publishable key>`
     - `CLERK_SECRET_KEY` = `<your Clerk secret key>`
     - `APP_ENV` = `production`
     - `STORAGE_BACKEND` = `local`
     - `LOCAL_STORAGE_DIR` = `/tmp/sentinelci-storage`
     - `SENTINELCI_AUTO_SEED_DEMO` = `true`
     - `SENTINELCI_KMS_KEY_ID` = `kms-v1`
     - `SENTINELCI_JWT_SECRET` = `<any 32+ char random string>`
     - `SENTINELCI_KMS_MASTER_KEY` = `<any 32+ char random string>`
     - `SENTINELCI_WORKER_TOKEN` = `<any 32+ char random string>`
  4. Redeploy with `vercel deploy --prod` (or push to GitHub). The top bar automatically switches to **Sign in (Clerk)** and connects directly to **Supabase PostgreSQL**.
- **Make it public without a Vercel login:** Go to **Vercel Dashboard -> Project Settings -> Deployment Protection** and turn off **Vercel Authentication**.

### Option B2: Render Manual Free Web Service (NO Blueprint — $0/mo, No Credit Card)
Instead of Blueprints, create a regular **Web Service** manually:
1. Push your branch to GitHub.
2. Create a free Postgres database at **[Supabase](https://supabase.com/)** ($0 forever, never expires like Render's 30-day Postgres).
3. In [Render Dashboard](https://dashboard.render.com/), click **New + -> Web Service** (NOT Blueprint).
4. Connect your GitHub repo -> choose **Docker** runtime -> select the **Free ($0/month)** instance type.
5. Add these Environment Variables:
   - `APP_ENV=production`
   - `DATABASE_URL=<your Supabase Transaction Pooler postgresql:// connection string>`
   - `CLERK_PUBLISHABLE_KEY=<your Clerk pk_...>` (optional)
   - `CLERK_SECRET_KEY=<your Clerk sk_...>` (optional)
   - `STORAGE_BACKEND=local`
   - `LOCAL_STORAGE_DIR=/tmp/sentinelci-storage`
   - `SENTINELCI_AUTO_SEED_DEMO=true`
   - `SENTINELCI_KMS_KEY_ID=kms-v1`
   - `SENTINELCI_JWT_SECRET=<32+ random chars>`
   - `SENTINELCI_KMS_MASTER_KEY=<32+ random chars>`
   - `SENTINELCI_WORKER_TOKEN=<32+ random chars>`
   - `ALLOWED_ORIGINS=https://dashboard-sooty-six-33.vercel.app`
6. Click **Create Web Service** (`Dockerfile` automatically binds to Render's `$PORT`).

### Option B3: Hugging Face Spaces (Docker SDK — $0 Forever, 2 vCPU / 16 GB RAM, No Credit Card)
1. Create a new Space at [huggingface.co/new-space](https://huggingface.co/new-space) -> choose **Docker -> Blank** -> **CPU basic (Free)**.
2. Push this repo (`Dockerfile` automatically respects `$PORT`; set `PORT=7860` in Space Variables, plus the same env vars above with your Supabase `DATABASE_URL` and optional Clerk keys).
3. Your live API & dashboard are served at `https://<your-user>-<space-name>.hf.space/dashboard` (already allowed in `app/dashboard/vercel.json` CSP).

### Option B4: Koyeb Free Web Service ($0/mo)
1. Go to [app.koyeb.com](https://app.koyeb.com/) -> **Create Web Service -> GitHub -> Docker**.
2. Choose **Free** instance type, port `8000`, healthcheck `/readyz`, and add your Supabase `DATABASE_URL` + optional Clerk keys + env vars above.

### Connecting the Static Vercel Showcase to Any Hosted Option B URL
Open:
```text
https://dashboard-sooty-six-33.vercel.app/?api=https://<your-free-backend-url>
```
Or click **Sign in** and paste your backend URL into **Control plane URL**.

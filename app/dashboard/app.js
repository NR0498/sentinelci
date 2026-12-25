(() => {
  "use strict";

  const SESSION_TOKEN_KEY = "sentinelci_access_token";
  const SELECTED_ORG_KEY = "sentinelci_org_id";
  const SELECTED_PROJECT_KEY = "sentinelci_project_id";
  const API_BASE_KEY = "sentinelci_api_base";

  const VIEW_TITLES = {
    overview: [
      "Security & Delivery Overview",
      "Track release gates, scan evidence, and isolated DAG pipelines in one workspace.",
    ],
    walkthrough: [
      "How SentinelCI Works",
      "Interactive 25-second visual walkthrough of webhook verification, gVisor sandboxing, 5-layer scans, and atomic deploys.",
    ],
    pipelines: [
      "Pipelines, DAG Jobs & Logs",
      "Inspect versioned .sentinelci.yml runs, dependency graphs, and redacted step logs.",
    ],
    findings: [
      "Findings & Time-Bound Waivers",
      "Triage SAST, SCA, container, secret, and IaC findings with audited expiring waivers.",
    ],
    artifacts: [
      "Artifacts & Evidence",
      "Analyze security reports, verify SHA-256 checksums, and inspect stored SBOMs.",
    ],
    settings: [
      "Project Settings & Security Controls",
      "Manage release policies, write-only secrets, environments, webhooks, and scoped tokens.",
    ],
  };

  function resolveInitialApiBase() {
    const params = new URLSearchParams(window.location.search);
    const fromQuery = (params.get("api") || "").trim().replace(/\/+$/, "");
    if (fromQuery && /^https?:\/\//i.test(fromQuery)) {
      localStorage.setItem(API_BASE_KEY, fromQuery);
      return fromQuery;
    }
    return (localStorage.getItem(API_BASE_KEY) || "").trim().replace(/\/+$/, "");
  }

  const state = {
    mode: "connecting", // "live" | "demo" | "connecting"
    liveAvailable: false,
    authConfig: {
      clerk_enabled: false,
      clerk_publishable_key: null,
      clerk_frontend_api: null,
      database_provider: "sqlite",
    },
    clerk: null,
    apiBase: resolveInitialApiBase(),
    token: sessionStorage.getItem(SESSION_TOKEN_KEY) || "",
    user: null,
    orgs: [],
    projects: [],
    demoProjectsById: new Map(),
    selectedOrgId: localStorage.getItem(SELECTED_ORG_KEY) || "",
    selectedProjectId: localStorage.getItem(SELECTED_PROJECT_KEY) || "",
    currentView: "overview",
    runs: [],
    selectedRunId: null,
    selectedStepId: null,
    selectedRunJobs: [],
    activeLogText: "",
    activeLogSource: "",
    findings: [],
    findingsTotal: 0,
    waivers: [],
    artifacts: [],
    artifactsTotal: 0,
    policy: null,
    secrets: [],
    environments: [],
    channels: [],
    tokens: [],
    pipelineConfigs: [],
    retryCallback: null,
  };

  const $ = (id) => document.getElementById(id);

  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatDate(iso) {
    if (!iso) return "N/A";
    const parsed = new Date(iso);
    if (Number.isNaN(parsed.getTime())) return String(iso);
    return parsed.toLocaleString(undefined, {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  function formatBytes(bytes) {
    const n = Number(bytes || 0);
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }

  function pillClass(status) {
    const s = String(status || "").toLowerCase();
    if (["passed", "pass", "clean", "active", "healthy", "fixed", "allow"].includes(s)) {
      return "good";
    }
    if (
      [
        "failed",
        "fail",
        "critical",
        "high",
        "cancelled",
        "timed_out",
        "blocked",
        "revoked",
      ].includes(s)
    ) {
      return "bad";
    }
    if (
      [
        "running",
        "queued",
        "pending",
        "waiting_approval",
        "awaiting_approval",
        "medium",
        "waived",
        "skipped",
        "review",
      ].includes(s)
    ) {
      return "neutral";
    }
    return "info";
  }

  function showBanner(message, type = "error", onRetry = null) {
    const banner = $("global-banner");
    const text = $("global-banner-text");
    const retryBtn = $("global-retry-btn");
    banner.hidden = false;
    banner.className = `banner ${type}`;
    text.textContent = message;
    state.retryCallback = onRetry;
    retryBtn.hidden = typeof onRetry !== "function";
  }

  function hideBanner() {
    $("global-banner").hidden = true;
    state.retryCallback = null;
  }

  function setInlineMessage(id, message, isError = false) {
    const el = $(id);
    if (!el) return;
    el.textContent = message;
    el.className = isError ? "inline-msg error" : "inline-msg";
  }

  function setConnectionStatus(dotClass, label, detail, pillText, pillTone) {
    $("connection-dot").className = `status-dot ${dotClass}`;
    $("connection-label").textContent = label;
    $("connection-detail").textContent = detail;
    const modePill = $("mode-pill");
    modePill.textContent = pillText;
    modePill.className = `pill ${pillTone}`;
  }

  function setSyncTimestamp(label) {
    $("last-updated").textContent = label || `Synced ${new Date().toLocaleTimeString()}`;
  }

  function setScoreBar(score) {
    const bar = $("kpi-score-bar");
    const clamped = Math.max(0, Math.min(100, Number(score || 0)));
    bar.style.transform = `scaleX(${(clamped / 100).toFixed(3)})`;
    bar.style.backgroundColor =
      clamped >= 85 ? "var(--accent)" : clamped >= 60 ? "var(--warn)" : "var(--danger)";
  }

  function dbProviderLabel() {
    const p = state.authConfig?.database_provider;
    if (p === "supabase") return "Supabase PostgreSQL";
    if (p === "postgresql") return "PostgreSQL";
    return "SQLite";
  }

  function updateAccountUi() {
    const emailEl = $("account-email");
    const authBtn = $("auth-action-btn");
    const mobileBtn = $("mobile-auth-btn");
    const headerBtn = $("header-auth-btn");
    const clerkBtn = $("clerk-signin-btn");
    const clerkNote = $("clerk-status-note");

    if (clerkBtn && clerkNote) {
      if (state.authConfig?.clerk_enabled) {
        clerkBtn.textContent = "Sign in with Clerk";
        clerkNote.textContent = `Clerk SSO active (${dbProviderLabel()} backend).`;
      } else {
        clerkBtn.textContent = "Sign in with Clerk (Configure keys)";
        clerkNote.textContent =
          "Add CLERK_PUBLISHABLE_KEY in Vercel env vars to enable Clerk OAuth/passkey login, or sign in with email below.";
      }
    }

    if (state.user) {
      emailEl.textContent = state.user.email;
      authBtn.textContent = "Sign out";
      mobileBtn.textContent = "Sign out";
      if (headerBtn) headerBtn.textContent = "Sign out";
      return;
    }

    const signInLabel = state.authConfig?.clerk_enabled ? "Sign in (Clerk)" : "Sign in";
    emailEl.textContent = state.liveAvailable
      ? `Preview (${dbProviderLabel()})`
      : "Interactive portfolio demo";
    authBtn.textContent = signInLabel;
    mobileBtn.textContent = "Sign in";
    if (headerBtn) headerBtn.textContent = signInLabel;
  }

  async function initClerkIfConfigured() {
    const cfg = state.authConfig;
    if (!cfg || !cfg.clerk_enabled || !cfg.clerk_publishable_key || !cfg.clerk_frontend_api) {
      return null;
    }
    if (state.clerk) return state.clerk;

    try {
      await new Promise((resolve, reject) => {
        if (window.Clerk) {
          resolve();
          return;
        }
        const script = document.createElement("script");
        script.async = true;
        script.crossOrigin = "anonymous";
        script.src = `https://${cfg.clerk_frontend_api}/npm/@clerk/clerk-js@5/dist/clerk.browser.js`;
        script.setAttribute("data-clerk-publishable-key", cfg.clerk_publishable_key);
        script.addEventListener("load", () => resolve());
        script.addEventListener("error", () => reject(new Error("Failed to load Clerk JS SDK")));
        document.head.appendChild(script);
      });

      if (window.Clerk && typeof window.Clerk.load === "function") {
        await window.Clerk.load();
        state.clerk = window.Clerk;
        state.clerk.addListener(async ({ session }) => {
          if (session && !state.user) {
            const clerkJwt = await session.getToken().catch(() => null);
            if (clerkJwt) {
              await completeClerkSignIn(clerkJwt);
            }
          }
        });
        return state.clerk;
      }
    } catch (err) {
      showBanner(`Clerk SDK unavailable: ${err.message}. You can still sign in below.`, "info");
    }
    return null;
  }

  async function completeClerkSignIn(clerkJwt) {
    state.token = clerkJwt;
    sessionStorage.setItem(SESSION_TOKEN_KEY, clerkJwt);
    const me = await apiFetch("/api/v1/auth/me", { suppressAuthModal: true });
    state.mode = "live";
    state.user = me;
    closeDialog("auth-dialog");
    setConnectionStatus(
      "good",
      "Control Plane Live",
      `Clerk + ${dbProviderLabel()} connected`,
      "Live API",
      "good"
    );
    updateAccountUi();
    await loadOrganizationsAndProjects();
  }

  function openDialog(id) {
    const dlg = $(id);
    if (!dlg) return;
    if (typeof dlg.showModal === "function") {
      if (!dlg.open) dlg.showModal();
    } else {
      dlg.setAttribute("open", "open");
    }
  }

  function closeDialog(id) {
    const dlg = $(id);
    if (!dlg) return;
    if (typeof dlg.close === "function" && dlg.open) {
      dlg.close();
    } else {
      dlg.removeAttribute("open");
    }
  }

  function setMobileDrawer(open) {
    const sidebar = $("sidebar-nav");
    const backdrop = $("nav-backdrop");
    const toggle = $("mobile-menu-toggle");
    sidebar.classList.toggle("open", open);
    backdrop.hidden = !open;
    backdrop.classList.toggle("open", open);
    toggle.setAttribute("aria-expanded", open ? "true" : "false");
    if (!open && document.activeElement && sidebar.contains(document.activeElement)) {
      toggle.focus();
    }
  }

  function apiUrl(path) {
    if (/^https?:\/\//i.test(path)) return path;
    return state.apiBase ? `${state.apiBase}${path}` : path;
  }

  async function apiFetch(path, options = {}) {
    const headers = new Headers(options.headers || {});
    if (state.token) {
      headers.set("Authorization", `Bearer ${state.token}`);
    }
    if (options.json !== undefined) {
      headers.set("Content-Type", "application/json");
    }

    const fetchOpts = {
      method: options.method || "GET",
      headers,
      credentials: state.apiBase ? "omit" : "same-origin",
    };
    if (options.json !== undefined) {
      fetchOpts.body = JSON.stringify(options.json);
    } else if (options.body !== undefined) {
      fetchOpts.body = options.body;
    }

    const response = await fetch(apiUrl(path), fetchOpts);
    if (response.status === 204) {
      return null;
    }

    const contentType = response.headers.get("content-type") || "";
    let payload = null;
    if (contentType.includes("application/json")) {
      payload = await response.json().catch(() => null);
    } else {
      payload = await response.text().catch(() => "");
    }

    if (!response.ok) {
      const detail =
        payload && typeof payload === "object" && payload.detail
          ? typeof payload.detail === "string"
            ? payload.detail
            : JSON.stringify(payload.detail)
          : typeof payload === "string" && payload
          ? payload
          : `Request failed (${response.status})`;
      const err = new Error(detail);
      err.status = response.status;
      if (response.status === 401 && !options.suppressAuthModal) {
        state.user = null;
        updateAccountUi();
        openDialog("auth-dialog");
      }
      throw err;
    }

    return payload;
  }

  function switchView(viewName) {
    const target = VIEW_TITLES[viewName] ? viewName : "overview";
    state.currentView = target;

    document.querySelectorAll(".view-section").forEach((section) => {
      const active = section.id === `view-${target}`;
      section.hidden = !active;
      section.classList.remove("is-visible");
      if (active) {
        void section.offsetWidth;
        section.classList.add("is-visible");
      }
    });

    document.querySelectorAll(".nav-link").forEach((link) => {
      const isCurrent = link.dataset.view === target;
      link.classList.toggle("active", isCurrent);
      if (isCurrent) {
        link.setAttribute("aria-current", "page");
      } else {
        link.removeAttribute("aria-current");
      }
    });

    document.querySelectorAll(".tab-btn").forEach((tab) => {
      const isCurrent = tab.dataset.view === target;
      tab.classList.toggle("active", isCurrent);
      tab.setAttribute("aria-selected", isCurrent ? "true" : "false");
    });

    if (target === "walkthrough") {
      explainer.start();
    } else {
      explainer.pauseIfHidden();
    }

    const [title, subtitle] = VIEW_TITLES[target];
    $("page-title").textContent = title;
    $("page-subtitle").textContent = subtitle;
    if (window.location.hash !== `#${target}`) {
      history.replaceState(null, "", `#${target}`);
    }
    setMobileDrawer(false);
  }

  function renderSelectOptions() {
    const orgSelect = $("org-select");
    if (!state.orgs.length) {
      orgSelect.innerHTML = `<option value="">${
        state.user ? "Create an organization (+)" : "Sign in to load"
      }</option>`;
    } else {
      orgSelect.innerHTML = state.orgs
        .map(
          (org) =>
            `<option value="${escapeHtml(org.id)}"${
              org.id === state.selectedOrgId ? " selected" : ""
            }>${escapeHtml(org.name)}</option>`
        )
        .join("");
    }

    const projSelect = $("project-select");
    if (!state.projects.length) {
      projSelect.innerHTML = `<option value="">${
        state.selectedOrgId ? "Create a project (+)" : "No project selected"
      }</option>`;
    } else {
      projSelect.innerHTML = state.projects
        .map(
          (proj) =>
            `<option value="${escapeHtml(proj.id)}"${
              proj.id === state.selectedProjectId ? " selected" : ""
            }>${escapeHtml(proj.name)}</option>`
        )
        .join("");
    }
  }

  function renderEmptyProjectViews(message) {
    $("kpi-score").textContent = "--";
    $("kpi-security-badge").textContent = "--";
    $("kpi-security-badge").className = "pill neutral";
    setScoreBar(0);
    $("kpi-score-meta").textContent = message;
    $("kpi-run-number").textContent = "--";
    $("kpi-run-badge").textContent = "--";
    $("kpi-run-badge").className = "pill neutral";
    $("kpi-run-meta").textContent = message;
    $("kpi-coverage").textContent = "--";
    $("kpi-gate-label").textContent = "Pending";
    $("kpi-gate-badge").textContent = "--";
    $("kpi-gate-badge").className = "pill neutral";
    $("kpi-gate-meta").textContent = message;
    $("trend-count-label").textContent = "0 runs";
    $("trend-container").innerHTML = `<div class="state-box">${escapeHtml(message)}</div>`;
    $("open-finding-total").textContent = "0 open";
    ["critical", "high", "medium", "low"].forEach((sev) => {
      $(`sev-${sev}`).textContent = "0";
    });
    $("overview-runs-list").innerHTML = `<div class="state-box">${escapeHtml(message)}</div>`;
    $("pipelines-runs-list").innerHTML = `<div class="state-box">${escapeHtml(message)}</div>`;
    $("dag-graph-container").innerHTML = `<div class="state-box">${escapeHtml(message)}</div>`;
    $("findings-table-container").innerHTML = `<div class="state-box">${escapeHtml(message)}</div>`;
    $("waivers-list").innerHTML = `<div class="state-box">${escapeHtml(message)}</div>`;
    $("artifacts-list").innerHTML = `<div class="state-box">${escapeHtml(message)}</div>`;
    $("secrets-list").innerHTML = `<div class="state-box">${escapeHtml(message)}</div>`;
    $("envs-list").innerHTML = `<div class="state-box">${escapeHtml(message)}</div>`;
    $("channels-list").innerHTML = `<div class="state-box">${escapeHtml(message)}</div>`;
  }

  function renderTrendSvg(points) {
    const container = $("trend-container");
    $("trend-count-label").textContent = `${points.length} run${points.length === 1 ? "" : "s"}`;

    if (!points.length) {
      container.innerHTML =
        '<div class="state-box">No historical runs recorded yet. Trigger or submit a run to chart trends.</div>';
      return;
    }

    const width = 560;
    const height = 224;
    const padX = 42;
    const padY = 22;
    const bottomY = height - padY;
    const plotW = width - padX * 2;
    const plotH = height - padY * 2;

    const coords = points.map((pt, idx) => {
      const ratio = points.length === 1 ? 0.5 : idx / (points.length - 1);
      const x = padX + ratio * plotW;
      const clampedScore = Math.max(0, Math.min(100, Number(pt.score ?? 0)));
      const y = padY + ((100 - clampedScore) / 100) * plotH;
      return { x, y, pt, score: clampedScore };
    });

    const gridLines = [0, 25, 50, 75, 100]
      .map((val) => {
        const y = padY + ((100 - val) / 100) * plotH;
        return `
          <line class="chart-grid" x1="${padX}" y1="${y}" x2="${width - padX}" y2="${y}" />
          <text class="chart-label" x="6" y="${y + 4}">${val}</text>
        `;
      })
      .join("");

    const linePts = coords.map((c) => `${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(" ");
    const areaPath =
      coords.length > 1
        ? `<polygon class="chart-area" points="${coords[0].x.toFixed(1)},${bottomY} ${linePts} ${coords[
            coords.length - 1
          ].x.toFixed(1)},${bottomY}" />`
        : "";
    const polyline =
      coords.length > 1 ? `<polyline class="chart-line" points="${linePts}" />` : "";

    const dots = coords
      .map(
        (c) => `
        <circle class="chart-point" cx="${c.x.toFixed(1)}" cy="${c.y.toFixed(1)}" r="4.5">
          <title>Run #${escapeHtml(c.pt.run_number)}: score ${c.score}/100, coverage ${Number(
            c.pt.coverage || 0
          ).toFixed(1)}%</title>
        </circle>
        <text class="chart-label" x="${c.x.toFixed(1)}" y="${height - 3}" text-anchor="middle">#${escapeHtml(
          c.pt.run_number
        )}</text>
      `
      )
      .join("");

    container.innerHTML = `
      <svg class="chart-svg" viewBox="0 0 ${width} ${height}" role="img" aria-label="Security score trend across ${points.length} runs">
        <defs>
          <linearGradient id="scoreAreaGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="#34d399" stop-opacity="0.22" />
            <stop offset="100%" stop-color="#34d399" stop-opacity="0" />
          </linearGradient>
        </defs>
        ${gridLines}
        ${areaPath}
        ${polyline}
        ${dots}
      </svg>
    `;
  }

  function renderOverviewFromRuns(runs, openFindings) {
    const latest = runs[0] || null;
    if (!latest) {
      $("kpi-score").textContent = "--";
      $("kpi-security-badge").textContent = "None";
      $("kpi-security-badge").className = "pill neutral";
      setScoreBar(0);
      $("kpi-score-meta").textContent = "No pipeline runs recorded for this project yet.";
      $("kpi-run-number").textContent = "--";
      $("kpi-run-badge").textContent = "Idle";
      $("kpi-run-badge").className = "pill neutral";
      $("kpi-run-meta").textContent = "Trigger a DAG run or submit CI evidence.";
      $("kpi-coverage").textContent = "--";
      $("kpi-gate-label").textContent = "Pending";
      $("kpi-gate-badge").textContent = "Pending";
      $("kpi-gate-badge").className = "pill neutral";
      $("kpi-gate-meta").textContent = "Fail-closed policy enforcement.";
    } else {
      const score = Number(latest.security_score ?? 0);
      $("kpi-score").textContent = String(score);
      $("kpi-security-badge").textContent = latest.security_status || "pending";
      $("kpi-security-badge").className = `pill ${pillClass(latest.security_status)}`;
      setScoreBar(score);
      $("kpi-score-meta").textContent = `Branch ${latest.branch} · ${
        latest.evidence_complete ? "Complete scanner evidence" : "Awaiting full evidence"
      }`;

      $("kpi-run-number").textContent = `#${latest.run_number}`;
      $("kpi-run-badge").textContent = latest.status;
      $("kpi-run-badge").className = `pill ${pillClass(latest.status)}`;
      $("kpi-run-meta").textContent = `${latest.trigger_event} by ${latest.actor} · ${formatDate(
        latest.created_at
      )}`;

      const cov = Number(latest.coverage_percent ?? 0);
      $("kpi-coverage").textContent = `${cov.toFixed(1)}%`;

      const gatePass = Boolean(latest.gate_passed);
      $("kpi-gate-label").textContent = gatePass ? "Passed" : "Blocked";
      $("kpi-gate-badge").textContent = gatePass ? "Allow" : "Fail-Closed";
      $("kpi-gate-badge").className = `pill ${gatePass ? "good" : "bad"}`;
      $("kpi-gate-meta").textContent =
        latest.gate_reasons && latest.gate_reasons.length
          ? latest.gate_reasons[0]
          : gatePass
          ? "All configured policy gates passed."
          : "Run has not cleared all release gates.";
    }

    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    openFindings
      .filter((f) => f.status === "open")
      .forEach((f) => {
        const sev = String(f.severity || "").toLowerCase();
        if (sev in counts) counts[sev] += 1;
      });
    const totalOpen = counts.critical + counts.high + counts.medium + counts.low;
    $("open-finding-total").textContent = `${totalOpen} open`;
    $("sev-critical").textContent = String(counts.critical);
    $("sev-high").textContent = String(counts.high);
    $("sev-medium").textContent = String(counts.medium);
    $("sev-low").textContent = String(counts.low);

    renderRunsList($("overview-runs-list"), runs.slice(0, 5), true);
    renderRunsList($("pipelines-runs-list"), runs, false);
  }

  function renderRunsList(container, runs, compact) {
    if (!runs.length) {
      container.innerHTML =
        '<div class="state-box">No pipeline runs yet. Save a .sentinelci.yml config and trigger a run.</div>';
      return;
    }

    container.innerHTML = runs
      .map((run) => {
        const canCancel = ["queued", "running", "waiting_approval", "awaiting_approval"].includes(
          run.status
        );
        const canApprove = ["waiting_approval", "awaiting_approval", "queued"].includes(
          run.status
        );
        const shaShort = run.commit_sha ? run.commit_sha.slice(0, 7) : "no-sha";
        return `
          <div class="row-card">
            <div class="row-main">
              <strong>Run #${escapeHtml(run.run_number)} · ${escapeHtml(run.branch)} (${escapeHtml(
                shaShort
              )})</strong>
              <small>${escapeHtml(run.trigger_event)} · actor ${escapeHtml(
                run.actor
              )} · trust ${escapeHtml(run.trust_level)} · score ${escapeHtml(
                run.security_score
              )}/100 · ${escapeHtml(formatDate(run.created_at))}</small>
            </div>
            <div class="row-actions">
              <span class="pill ${pillClass(run.status)}">${escapeHtml(run.status)}</span>
              <button class="button secondary small" type="button" data-action="inspect-run" data-run-id="${escapeHtml(
                run.id
              )}">Inspect DAG</button>
              ${
                !compact
                  ? `
                ${
                  canApprove
                    ? `<button class="button secondary small" type="button" data-action="approve-run" data-run-id="${escapeHtml(
                        run.id
                      )}">Approve</button>`
                    : ""
                }
                ${
                  canCancel
                    ? `<button class="button danger small" type="button" data-action="cancel-run" data-run-id="${escapeHtml(
                        run.id
                      )}">Cancel</button>`
                    : ""
                }
                <button class="button secondary small" type="button" data-action="retry-run" data-run-id="${escapeHtml(
                  run.id
                )}">Retry</button>
              `
                  : ""
              }
            </div>
          </div>
        `;
      })
      .join("");
  }

  function computeDagLayers(jobs) {
    const byKey = new Map();
    jobs.forEach((j) => byKey.set(j.job_key, j));

    const depthMemo = new Map();
    function getDepth(jobKey, visiting = new Set()) {
      if (depthMemo.has(jobKey)) return depthMemo.get(jobKey);
      if (visiting.has(jobKey)) return 0;
      visiting.add(jobKey);
      const job = byKey.get(jobKey);
      const deps = (job && Array.isArray(job.depends_on) ? job.depends_on : []).filter((d) =>
        byKey.has(d)
      );
      const depth = deps.length
        ? 1 + Math.max(...deps.map((dep) => getDepth(dep, new Set(visiting))))
        : 0;
      depthMemo.set(jobKey, depth);
      return depth;
    }

    const layers = new Map();
    jobs.forEach((job) => {
      const layer = getDepth(job.job_key);
      if (!layers.has(layer)) layers.set(layer, []);
      layers.get(layer).push(job);
    });

    return Array.from(layers.entries()).sort((a, b) => a[0] - b[0]);
  }

  function renderDagGraph(runId, jobs) {
    const container = $("dag-graph-container");
    const run = state.runs.find((r) => r.id === runId);
    $("dag-run-subtitle").textContent = run
      ? `Run #${run.run_number} (${run.branch}) · ${jobs.length} job${jobs.length === 1 ? "" : "s"}`
      : "Select a run to inspect jobs.";

    if (!jobs.length) {
      container.innerHTML =
        '<div class="state-box">This run has no DAG jobs (evidence-only submission or pending dispatch).</div>';
      return;
    }

    const layers = computeDagLayers(jobs);
    container.innerHTML = layers
      .map(
        ([layerIdx, layerJobs]) => `
        <div class="dag-layer">
          <div class="dag-layer-title">Stage ${layerIdx + 1}</div>
          ${layerJobs
            .map((job) => {
              const depsLabel =
                job.depends_on && job.depends_on.length
                  ? `Needs: ${job.depends_on.join(", ")}`
                  : "Root job";
              const stepsHtml = (job.steps || [])
                .map((step) => {
                  const isSel = step.id === state.selectedStepId;
                  return `
                  <button
                    class="button secondary small dag-step-btn${isSel ? " selected" : ""}"
                    type="button"
                    data-action="load-step-logs"
                    data-run-id="${escapeHtml(runId)}"
                    data-step-id="${escapeHtml(step.id)}"
                    data-step-name="${escapeHtml(job.name)} / ${escapeHtml(step.name)}"
                  >
                    <span>${escapeHtml(step.name)}</span>
                    <span class="pill ${pillClass(step.status)}">${escapeHtml(step.status)}</span>
                  </button>
                `;
                })
                .join("");

              return `
                <div class="dag-job-card">
                  <div class="row-actions">
                    <strong>${escapeHtml(job.name)}</strong>
                    <span class="pill ${pillClass(job.status)}">${escapeHtml(job.status)}</span>
                  </div>
                  <small class="panel-sub">${escapeHtml(depsLabel)}${
                    job.environment_name ? ` · env ${escapeHtml(job.environment_name)}` : ""
                  }</small>
                  ${stepsHtml || '<small class="panel-sub">No steps defined.</small>'}
                </div>
              `;
            })
            .join("")}
        </div>
      `
      )
      .join("");
  }

  function renderFilteredLogs() {
    const query = ($("log-search-input").value || "").trim().toLowerCase();
    const viewer = $("log-viewer");
    if (!state.activeLogText) {
      viewer.textContent = "No log output captured for this step yet.";
      return;
    }
    if (!query) {
      viewer.textContent = state.activeLogText;
      return;
    }
    const matched = state.activeLogText
      .split(/\r?\n/)
      .filter((line) => line.toLowerCase().includes(query));
    viewer.textContent = matched.length
      ? matched.join("\n")
      : `No log lines matched "${query}".`;
  }

  function renderFindingsAndWaivers() {
    const query = ($("finding-search").value || "").trim().toLowerCase();
    const sevFilter = $("finding-severity-filter").value;
    const catFilter = $("finding-category-filter").value;
    const statusFilter = $("finding-status-filter").value;

    const filtered = state.findings.filter((f) => {
      if (sevFilter && String(f.severity || "").toLowerCase() !== sevFilter) return false;
      if (catFilter && String(f.category || "").toLowerCase() !== catFilter) return false;
      if (statusFilter && String(f.status || "").toLowerCase() !== statusFilter) return false;
      if (query) {
        const hay = [
          f.advisory_id,
          f.package_name,
          f.file_path,
          f.title,
          f.scanner,
          f.category,
        ]
          .join(" ")
          .toLowerCase();
        if (!hay.includes(query)) return false;
      }
      return true;
    });

    $("findings-reconciled-count").textContent = `Showing ${filtered.length} of ${state.findingsTotal}`;
    const container = $("findings-table-container");
    if (!filtered.length) {
      container.innerHTML =
        '<div class="state-box">No findings match the current filters.</div>';
    } else {
      container.innerHTML = filtered
        .map((f) => {
          const target = f.package_name
            ? `${f.package_name} ${f.installed_version || ""}${
                f.fixed_version ? ` -> fix ${f.fixed_version}` : ""
              }`
            : f.file_path
            ? `${f.file_path}${f.line_number ? `:${f.line_number}` : ""}`
            : "Repository target";
          const canWaive = f.status === "open" && f.category !== "secrets";

          return `
            <div class="row-card">
              <div class="row-main">
                <strong>${escapeHtml(f.advisory_id)} · ${escapeHtml(
                  f.title || f.package_name || "Security finding"
                )}</strong>
                <small>${escapeHtml(String(f.category || "sca").toUpperCase())} (${escapeHtml(
                  f.scanner || "Trivy"
                )}) · ${escapeHtml(target)}</small>
              </div>
              <div class="row-actions">
                <span class="pill ${pillClass(f.severity)}">${escapeHtml(f.severity)}</span>
                <span class="pill ${pillClass(f.status)}">${escapeHtml(f.status)}</span>
                ${
                  canWaive
                    ? `<button
                        class="button secondary small"
                        type="button"
                        data-action="open-waiver"
                        data-finding-id="${escapeHtml(f.id)}"
                        data-finding-label="${escapeHtml(f.advisory_id)} (${escapeHtml(f.severity)})"
                      >Waive</button>`
                    : f.category === "secrets" && f.status === "open"
                    ? '<span class="pill bad">Zero-tolerance</span>'
                    : ""
                }
              </div>
            </div>
          `;
        })
        .join("");
    }

    const waiversEl = $("waivers-list");
    if (!state.waivers.length) {
      waiversEl.innerHTML = '<div class="state-box">No waivers recorded for this project.</div>';
    } else {
      waiversEl.innerHTML = state.waivers
        .map((w) => {
          const revoked = Boolean(w.revoked_at);
          const expired = new Date(w.expires_at).getTime() <= Date.now();
          const badge = revoked ? "revoked" : expired ? "expired" : "active";
          return `
            <div class="row-card">
              <div class="row-main">
                <strong>Fingerprint ${escapeHtml(w.fingerprint)} · Approved by ${escapeHtml(
                  w.approved_by
                )}</strong>
                <small>${escapeHtml(w.reason)} · Expires ${escapeHtml(
                  formatDate(w.expires_at)
                )}</small>
              </div>
              <div class="row-actions">
                <span class="pill ${pillClass(badge)}">${escapeHtml(badge)}</span>
                ${
                  !revoked && !expired
                    ? `<button class="button danger small" type="button" data-action="revoke-waiver" data-waiver-id="${escapeHtml(
                        w.id
                      )}">Revoke</button>`
                    : ""
                }
              </div>
            </div>
          `;
        })
        .join("");
    }
  }

  function renderArtifacts() {
    $("artifacts-total-pill").textContent = `${state.artifactsTotal} artifact${
      state.artifactsTotal === 1 ? "" : "s"
    }`;
    const listEl = $("artifacts-list");
    if (!state.artifacts.length) {
      listEl.innerHTML =
        '<div class="state-box">No artifacts indexed for this project yet. Upload a report above.</div>';
      return;
    }

    listEl.innerHTML = state.artifacts
      .map(
        (art) => `
        <div class="row-card">
          <div class="row-main">
            <strong>${escapeHtml(art.filename)}</strong>
            <small>${escapeHtml(formatBytes(art.size_bytes))} · SHA-256 ${escapeHtml(
              (art.sha256 || "").slice(0, 16)
            )}... · ${escapeHtml(formatDate(art.created_at))}</small>
          </div>
          <div class="row-actions">
            <span class="pill ${pillClass(art.analysis_status)}">${escapeHtml(
              art.analysis_status
            )}${art.analysis_score != null ? ` (${art.analysis_score})` : ""}</span>
            ${
              state.mode === "live"
                ? `<button class="button secondary small" type="button" data-action="download-artifact" data-artifact-id="${escapeHtml(
                    art.id
                  )}">Download</button>`
                : '<span class="pill info">Verified SHA-256</span>'
            }
          </div>
        </div>
      `
      )
      .join("");
  }

  function renderSettings() {
    if (state.policy) {
      $("policy-max-critical").value = String(state.policy.max_critical ?? 0);
      $("policy-max-high").value = String(state.policy.max_high ?? 0);
      $("policy-min-coverage").value = String(state.policy.min_coverage_percent ?? 0);
      $("policy-block-unknown").checked = Boolean(state.policy.block_on_unknown);
      $("policy-block-unfixed").checked = Boolean(state.policy.block_on_unfixed);
    }

    const secretsEl = $("secrets-list");
    if (!state.secrets.length) {
      secretsEl.innerHTML = '<div class="state-box">No encrypted secrets stored yet.</div>';
    } else {
      secretsEl.innerHTML = state.secrets
        .map(
          (sec) => `
          <div class="row-card">
            <div class="row-main">
              <strong>${escapeHtml(sec.name)}</strong>
              <small>KMS ${escapeHtml(sec.kms_key_id)} · Added by ${escapeHtml(
                sec.created_by
              )} · ${escapeHtml(formatDate(sec.updated_at))}</small>
            </div>
            <div class="row-actions">
              <span class="pill info">Write-only</span>
              <button class="button danger small" type="button" data-action="delete-secret" data-secret-id="${escapeHtml(
                sec.id
              )}">Delete</button>
            </div>
          </div>
        `
        )
        .join("");
    }

    const envsEl = $("envs-list");
    if (!state.environments.length) {
      envsEl.innerHTML = '<div class="state-box">No deployment environments configured.</div>';
    } else {
      envsEl.innerHTML = state.environments
        .map(
          (env) => `
          <div class="row-card">
            <div class="row-main">
              <strong>${escapeHtml(env.name)}</strong>
              <small>Branch pattern: ${escapeHtml(env.branch_pattern)}</small>
            </div>
            <div class="row-actions">
              <span class="pill ${env.requires_approval ? "neutral" : "info"}">${
                env.requires_approval ? "Approval required" : "Auto deploy"
              }</span>
              <button class="button danger small" type="button" data-action="delete-env" data-env-id="${escapeHtml(
                env.id
              )}">Delete</button>
            </div>
          </div>
        `
        )
        .join("");
    }

    const channelsEl = $("channels-list");
    if (!state.channels.length) {
      channelsEl.innerHTML = '<div class="state-box">No notification channels configured.</div>';
    } else {
      channelsEl.innerHTML = state.channels
        .map(
          (ch) => `
          <div class="row-card">
            <div class="row-main">
              <strong>${escapeHtml(ch.name)} (${escapeHtml(ch.channel_type)})</strong>
              <small>Events: ${escapeHtml((ch.events || []).join(", "))}</small>
            </div>
            <div class="row-actions">
              <span class="pill ${ch.is_active ? "good" : "neutral"}">${
                ch.is_active ? "Active" : "Inactive"
              }</span>
              <button class="button danger small" type="button" data-action="delete-channel" data-channel-id="${escapeHtml(
                ch.id
              )}">Delete</button>
            </div>
          </div>
        `
        )
        .join("");
    }

    const tokensEl = $("tokens-list");
    if (!state.tokens.length) {
      tokensEl.innerHTML = '<div class="state-box">No personal API tokens minted.</div>';
    } else {
      tokensEl.innerHTML = state.tokens
        .map((tok) => {
          const revoked = Boolean(tok.revoked_at);
          return `
            <div class="row-card">
              <div class="row-main">
                <strong>${escapeHtml(tok.name)} (${escapeHtml(tok.token_prefix)}...)</strong>
                <small>Scopes: ${escapeHtml((tok.scopes || []).join(", "))} · Expires ${escapeHtml(
                  formatDate(tok.expires_at)
                )}</small>
              </div>
              <div class="row-actions">
                <span class="pill ${revoked ? "bad" : "good"}">${
                  revoked ? "Revoked" : "Active"
                }</span>
                ${
                  !revoked
                    ? `<button class="button danger small" type="button" data-action="revoke-token" data-token-id="${escapeHtml(
                        tok.id
                      )}">Revoke</button>`
                    : ""
                }
              </div>
            </div>
          `;
        })
        .join("");
    }
  }

  function renderPipelineConfigs() {
    const active = state.pipelineConfigs.find((c) => c.is_active) || state.pipelineConfigs[0];
    if (active) {
      $("active-config-version").textContent = `v${active.version}`;
      $("active-config-version").className = "pill good";
      $("pipeline-yaml-input").value = active.raw_yaml;
    } else {
      $("active-config-version").textContent = "No config";
      $("active-config-version").className = "pill neutral";
      $("pipeline-yaml-input").value = "";
    }
  }

  function recalcDemoGate(demoProj) {
    const policy = demoProj.policy || { max_critical: 0, max_high: 0, min_coverage_percent: 0 };
    const open = (demoProj.findings || []).filter((f) => f.status === "open");
    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    let openSecrets = 0;
    open.forEach((f) => {
      if (f.category === "secrets") openSecrets += 1;
      const s = String(f.severity || "").toLowerCase();
      if (s in counts) counts[s] += 1;
    });

    const reasons = [];
    if (openSecrets > 0) {
      reasons.push(`Detected ${openSecrets} exposed secret finding(s) (zero-tolerance policy).`);
    }
    if (counts.critical > (policy.max_critical ?? 0)) {
      reasons.push(`Open critical findings (${counts.critical}) exceed policy limit (${policy.max_critical}).`);
    }
    if (counts.high > (policy.max_high ?? 0)) {
      reasons.push(`Open high findings (${counts.high}) exceed policy limit (${policy.max_high}).`);
    }

    const score = Math.max(
      0,
      100 - counts.critical * 20 - counts.high * 10 - counts.medium * 4 - counts.low * 1
    );
    const latest = demoProj.runs[0];
    if (latest) {
      latest.security_score = score;
      latest.gate_passed = reasons.length === 0;
      latest.gate_reasons = reasons;
      latest.security_status = latest.gate_passed ? "passed" : "failed";
      latest.status = latest.gate_passed ? "passed" : "failed";
    }
  }

  function renderDemoProject(projectId) {
    const demoProj =
      state.demoProjectsById.get(projectId) ||
      Array.from(state.demoProjectsById.values())[0];
    if (!demoProj) return;

    state.selectedProjectId = demoProj.id;
    state.runs = demoProj.runs || [];
    state.findings = demoProj.findings || [];
    state.findingsTotal = state.findings.length;
    state.waivers = demoProj.waivers || [];
    state.artifacts = demoProj.artifacts || [];
    state.artifactsTotal = state.artifacts.length;
    state.policy = demoProj.policy || null;
    state.pipelineConfigs = demoProj.pipeline_configs || [];
    state.environments = demoProj.environments || [];
    state.channels = demoProj.channels || [];
    state.tokens = demoProj.tokens || [];
    state.secrets = demoProj.secrets || [];

    renderSelectOptions();
    renderOverviewFromRuns(state.runs, state.findings);
    renderTrendSvg(demoProj.trends || []);
    renderFindingsAndWaivers();
    renderArtifacts();
    renderSettings();
    renderPipelineConfigs();

    if (state.runs.length) {
      const targetRunId = state.runs.some((r) => r.id === state.selectedRunId)
        ? state.selectedRunId
        : state.runs[0].id;
      inspectRun(targetRunId);
    }
    setSyncTimestamp("Interactive demo snapshot");
  }

  async function inspectRun(runId) {
    state.selectedRunId = runId;
    state.selectedStepId = null;

    if (state.mode === "demo") {
      const demoProj = state.demoProjectsById.get(state.selectedProjectId);
      const jobs = (demoProj && demoProj.jobs_by_run && demoProj.jobs_by_run[runId]) || [];
      state.selectedRunJobs = jobs;
      const firstStep = jobs.flatMap((j) => j.steps || [])[0];
      if (firstStep) {
        state.selectedStepId = firstStep.id;
        const stepLog =
          (demoProj && demoProj.logs_by_step && demoProj.logs_by_step[firstStep.id]) || "";
        state.activeLogText = stepLog;
        $("log-step-subtitle").textContent = `${firstStep.name} · redacted sandbox log (demo)`;
      } else {
        state.activeLogText = "No step logs recorded for this run.";
        $("log-step-subtitle").textContent = "Demo log preview";
      }
      renderDagGraph(runId, jobs);
      renderFilteredLogs();
      return;
    }

    try {
      const jobs = await apiFetch(`/api/v1/runs/${runId}/jobs`);
      state.selectedRunJobs = jobs || [];
      renderDagGraph(runId, state.selectedRunJobs);
      await loadRunSseStream(runId);
    } catch (err) {
      showBanner(`Could not load DAG jobs: ${err.message}`, "error", () => inspectRun(runId));
    }
  }

  async function loadStepLogs(runId, stepId, label) {
    state.selectedStepId = stepId;
    renderDagGraph(runId, state.selectedRunJobs);

    if (state.mode === "demo") {
      const demoProj = state.demoProjectsById.get(state.selectedProjectId);
      const stepLog = (demoProj && demoProj.logs_by_step && demoProj.logs_by_step[stepId]) || "";
      state.activeLogText = stepLog || "No log lines recorded for this demo step.";
      $("log-step-subtitle").textContent = `${label} · redacted sandbox log (demo)`;
      renderFilteredLogs();
      return;
    }

    $("log-step-subtitle").textContent = `Loading logs for ${label}...`;
    try {
      const data = await apiFetch(`/api/v1/runs/${runId}/steps/${stepId}/logs`);
      state.activeLogText = data.content || "";
      state.activeLogSource = data.source || "unknown";
      $("log-step-subtitle").textContent = `${label} · source: ${state.activeLogSource}`;
      renderFilteredLogs();
    } catch (err) {
      $("log-step-subtitle").textContent = `Failed to load ${label}`;
      showBanner(`Step log fetch failed: ${err.message}`, "error", () =>
        loadStepLogs(runId, stepId, label)
      );
    }
  }

  async function loadRunSseStream(runId) {
    try {
      const text = await apiFetch(`/api/v1/runs/${runId}/logs/stream`);
      const lines = [];
      String(text || "")
        .split(/\r?\n/)
        .forEach((line) => {
          if (line.startsWith("data:")) {
            const raw = line.slice(5).trim();
            try {
              const evt = JSON.parse(raw);
              if (evt.content) {
                lines.push(`[${evt.job_key || "job"}/${evt.step_name || "step"}] ${evt.content}`);
              }
            } catch {
              lines.push(raw);
            }
          }
        });
      state.activeLogText = lines.join("\n");
      $("log-step-subtitle").textContent = `Run SSE stream (${lines.length} event${
        lines.length === 1 ? "" : "s"
      })`;
      renderFilteredLogs();
    } catch (err) {
      $("log-viewer").textContent = `Log stream unavailable: ${err.message}`;
    }
  }

  async function loadProjectData() {
    if (state.mode === "demo") {
      renderDemoProject(state.selectedProjectId);
      return;
    }

    if (!state.selectedProjectId) {
      renderEmptyProjectViews("Select or create a project to view live pipeline and security data.");
      return;
    }

    hideBanner();
    const pid = state.selectedProjectId;
    const requests = [
      ["runs", apiFetch(`/api/v1/projects/${pid}/runs?limit=25`)],
      ["trends", apiFetch(`/api/v1/projects/${pid}/trends?limit=20`)],
      ["findings", apiFetch(`/api/v1/projects/${pid}/findings?limit=100`)],
      ["waivers", apiFetch(`/api/v1/projects/${pid}/waivers?limit=50`)],
      ["artifacts", apiFetch(`/api/v1/projects/${pid}/artifacts?limit=50`)],
      ["policy", apiFetch(`/api/v1/projects/${pid}/policy`)],
      ["configs", apiFetch(`/api/v1/projects/${pid}/pipeline-configs`)],
      ["environments", apiFetch(`/api/v1/projects/${pid}/environments`)],
      ["channels", apiFetch(`/api/v1/projects/${pid}/notifications/channels`)],
      ["tokens", apiFetch("/api/v1/auth/tokens")],
      ["secrets", apiFetch(`/api/v1/projects/${pid}/secrets`, { suppressAuthModal: true })],
    ];

    const settled = await Promise.allSettled(requests.map(([, p]) => p));
    const failed = [];
    const results = {};

    settled.forEach((outcome, index) => {
      const name = requests[index][0];
      if (outcome.status === "fulfilled") {
        results[name] = outcome.value;
      } else {
        if (name === "secrets" && outcome.reason && outcome.reason.status === 403) {
          results[name] = [];
        } else {
          failed.push(`${name}: ${outcome.reason?.message || "request failed"}`);
        }
      }
    });

    if (failed.length) {
      showBanner(`Some project data failed to load (${failed[0]}).`, "error", loadProjectData);
    }

    state.runs = results.runs?.items || [];
    state.findings = results.findings?.items || [];
    state.findingsTotal = Number(results.findings?.total ?? state.findings.length);
    state.waivers = results.waivers?.items || [];
    state.artifacts = results.artifacts?.items || [];
    state.artifactsTotal = Number(results.artifacts?.total ?? state.artifacts.length);
    state.policy = results.policy || null;
    state.pipelineConfigs = results.configs || [];
    state.environments = results.environments || [];
    state.channels = results.channels || [];
    state.tokens = results.tokens || [];
    state.secrets = results.secrets || [];

    renderOverviewFromRuns(state.runs, state.findings);
    renderTrendSvg(results.trends?.points || []);
    renderFindingsAndWaivers();
    renderArtifacts();
    renderSettings();
    renderPipelineConfigs();

    if (state.runs.length) {
      const targetRunId = state.runs.some((r) => r.id === state.selectedRunId)
        ? state.selectedRunId
        : state.runs[0].id;
      await inspectRun(targetRunId);
    } else {
      $("dag-graph-container").innerHTML =
        '<div class="state-box">Trigger a run to inspect its DAG execution graph.</div>';
      $("log-viewer").textContent = "No runs available yet.";
    }

    setSyncTimestamp();
  }

  async function loadOrganizationsAndProjects() {
    try {
      const orgPage = await apiFetch("/api/v1/organizations?limit=100");
      state.orgs = orgPage.items || [];
      if (!state.orgs.some((o) => o.id === state.selectedOrgId)) {
        state.selectedOrgId = state.orgs[0]?.id || "";
      }
      localStorage.setItem(SELECTED_ORG_KEY, state.selectedOrgId);

      if (state.selectedOrgId) {
        const projPage = await apiFetch(
          `/api/v1/projects?organization_id=${encodeURIComponent(state.selectedOrgId)}&limit=100`
        );
        state.projects = projPage.items || [];
      } else {
        state.projects = [];
      }

      if (!state.projects.some((p) => p.id === state.selectedProjectId)) {
        state.selectedProjectId = state.projects[0]?.id || "";
      }
      localStorage.setItem(SELECTED_PROJECT_KEY, state.selectedProjectId);

      renderSelectOptions();
      await loadProjectData();
    } catch (err) {
      showBanner(`Failed to load workspace: ${err.message}`, "error", loadOrganizationsAndProjects);
    }
  }

  async function sha256Hex(buffer) {
    if (!window.crypto || !window.crypto.subtle) {
      return "sha256-unavailable-in-insecure-context";
    }
    const digest = await window.crypto.subtle.digest("SHA-256", buffer);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }

  function analyzeReportClientSide(text, filename) {
    try {
      const parsed = JSON.parse(text);
      if (Array.isArray(parsed.Results)) {
        const counts = { critical: 0, high: 0, medium: 0, low: 0 };
        parsed.Results.forEach((res) => {
          (res.Vulnerabilities || []).forEach((v) => {
            const sev = String(v.Severity || "").toLowerCase();
            if (sev in counts) counts[sev] += 1;
          });
        });
        const score = Math.max(
          0,
          100 - counts.critical * 20 - counts.high * 10 - counts.medium * 4 - counts.low
        );
        const passed = counts.critical === 0 && counts.high === 0;
        return {
          status: passed ? "PASS" : "FAIL",
          score,
          detail: `Trivy JSON (${counts.critical}C / ${counts.high}H / ${counts.medium}M / ${counts.low}L)`,
        };
      }
      if (parsed.security && typeof parsed.security.score === "number") {
        const passed = Boolean(parsed.security.gate?.passed ?? parsed.security.status === "passed");
        return {
          status: passed ? "PASS" : "FAIL",
          score: parsed.security.score,
          detail: "SentinelCI result JSON",
        };
      }
    } catch {
      // Fall through to strict REVIEW classification
    }
    return {
      status: "REVIEW",
      score: null,
      detail: `Unrecognized format (${filename}) — fail-closed REVIEW`,
    };
  }

  async function loadReadOnlyDemoMode() {
    state.mode = "demo";
    setConnectionStatus(
      "neutral",
      "Interactive Demo",
      "Static portfolio host (no live API)",
      "Interactive Demo",
      "neutral"
    );
    updateAccountUi();

    try {
      let showcaseResp = await fetch("/dashboard-assets/data/showcase.json");
      if (!showcaseResp.ok) {
        showcaseResp = await fetch("/data/showcase.json");
      }
      if (showcaseResp.ok) {
        const showcase = await showcaseResp.json();
        state.orgs = showcase.organizations || [];
        state.projects = showcase.projects || [];
        state.demoProjectsById = new Map(state.projects.map((p) => [p.id, p]));
        state.selectedOrgId = state.orgs[0]?.id || "";
        state.selectedProjectId = state.projects[0]?.id || "";
        renderDemoProject(state.selectedProjectId);
        showBanner(
          "Interactive Demo Mode: switch projects in the sidebar to compare a passing release gate against a fail-closed blocked pipeline, inspect redacted DAG logs, test waivers, or upload a Trivy JSON file.",
          "info"
        );
        return;
      }

      const [latestResp, historyResp] = await Promise.all([
        fetch("/data/latest.json"),
        fetch("/data/history.json"),
      ]);
      if (!latestResp.ok) {
        throw new Error(`Demo snapshot returned HTTP ${latestResp.status}`);
      }
      const latest = await latestResp.json();
      const history = historyResp.ok ? await historyResp.json() : [];

      const runMeta = latest.run || {};
      const secMeta = latest.security || {};
      const qualMeta = latest.quality || {};
      const demoRun = {
        id: runMeta.id || "demo-latest",
        run_number: Number(runMeta.number || latest.run_number || 1),
        branch: runMeta.branch || latest.branch || "main",
        commit_sha: runMeta.commit || latest.commit_sha || "",
        actor: runMeta.actor || "snapshot",
        trigger_event: runMeta.event || "snapshot",
        trust_level: "trusted",
        status: secMeta.status || latest.security_status || "passed",
        security_status: secMeta.status || latest.security_status || "passed",
        security_score: Number(secMeta.score ?? latest.score ?? 0),
        coverage_percent: Number(qualMeta.coverage_percent ?? latest.coverage ?? 0),
        gate_passed: Boolean(secMeta.gate?.passed ?? secMeta.status === "passed"),
        gate_reasons: [],
        evidence_complete: true,
        created_at: latest.generated_at || new Date().toISOString(),
      };

      const findings = (secMeta.findings || latest.findings || []).map((f, idx) => ({
        id: `demo-${idx}`,
        advisory_id: f.id || f.advisory_id || "UNKNOWN",
        scanner: f.source || f.scanner || "Trivy",
        category: f.category || "sca",
        severity: String(f.severity || "unknown").toLowerCase(),
        package_name: f.package || f.pkg || f.package_name || "",
        installed_version: f.installed_version || "",
        fixed_version: f.fixed_version || "",
        file_path: f.file_path || "",
        title: f.title || "",
        status: "open",
      }));

      const trendPoints = (Array.isArray(history) ? history : []).map((h, i) => ({
        run_number: Number(h.run || h.run_number || i + 1),
        score: Number(h.score ?? 0),
        coverage: Number(h.coverage ?? 0),
      }));

      state.runs = [demoRun];
      state.findings = findings;
      state.findingsTotal = findings.length;
      renderOverviewFromRuns(state.runs, state.findings);
      renderTrendSvg(trendPoints);
      renderFindingsAndWaivers();
      renderArtifacts();
      setSyncTimestamp("Static snapshot");
    } catch (err) {
      showBanner(
        `Control plane unreachable and static demo snapshot unavailable: ${err.message}`,
        "error",
        bootstrap
      );
      renderEmptyProjectViews("Control plane unavailable.");
    }
  }

  async function bootstrap() {
    hideBanner();
    setConnectionStatus("neutral", "Checking backend", "Probing /readyz", "Connecting", "neutral");

    let liveHealthy = false;
    try {
      const resp = await fetch(apiUrl("/readyz"), {
        credentials: state.apiBase ? "omit" : "same-origin",
      });
      if (resp.ok) {
        const body = await resp.json().catch(() => ({}));
        if (body && (body.status === "ready" || body.database)) {
          liveHealthy = true;
        }
      }
    } catch {
      liveHealthy = false;
    }

    if (!liveHealthy) {
      state.liveAvailable = false;
      await loadReadOnlyDemoMode();
      return;
    }

    state.liveAvailable = true;
    try {
      const cfgResp = await fetch(apiUrl("/api/v1/auth/config"), {
        credentials: state.apiBase ? "omit" : "same-origin",
      });
      if (cfgResp.ok) {
        const cfg = await cfgResp.json().catch(() => null);
        if (cfg && typeof cfg === "object") {
          state.authConfig = cfg;
        }
      }
    } catch {
      // Optional auth config endpoint
    }

    const clerk = await initClerkIfConfigured();
    if (clerk && clerk.session) {
      const clerkJwt = await clerk.session.getToken().catch(() => null);
      if (clerkJwt) {
        state.token = clerkJwt;
        sessionStorage.setItem(SESSION_TOKEN_KEY, clerkJwt);
      }
    }

    state.mode = "live";
    setConnectionStatus(
      "good",
      "Control Plane Live",
      `${dbProviderLabel()} API connected`,
      "Live API",
      "good"
    );

    try {
      const me = await apiFetch("/api/v1/auth/me", { suppressAuthModal: true });
      state.user = me;
      updateAccountUi();
      await loadOrganizationsAndProjects();
    } catch {
      state.user = null;
      await loadReadOnlyDemoMode();
      setConnectionStatus(
        "good",
        "Control Plane Live",
        `${dbProviderLabel()} ready · click Sign in`,
        "Live API · Preview",
        "good"
      );
      showBanner(
        state.authConfig?.clerk_enabled
          ? `Control plane is online (${dbProviderLabel()}). Click Sign in (Clerk) in the top bar to switch to your live database.`
          : `Control plane is online (${dbProviderLabel()}). Click Sign in in the top bar (or use demo@sentinelci.dev) to switch from preview to your live database.`,
        "info"
      );
    }
  }

  async function handleSignOut() {
    try {
      await apiFetch("/api/v1/auth/logout", { method: "POST", suppressAuthModal: true });
    } catch {
      // Clear local session regardless of network outcome
    }
    state.token = "";
    state.user = null;
    state.orgs = [];
    state.projects = [];
    sessionStorage.removeItem(SESSION_TOKEN_KEY);
    updateAccountUi();
    renderSelectOptions();
    renderEmptyProjectViews("Signed out. Sign in to view your projects.");
  }

  function wireEvents() {
    $("mobile-menu-toggle").addEventListener("click", () => {
      const isOpen = $("sidebar-nav").classList.contains("open");
      setMobileDrawer(!isOpen);
    });
    $("mobile-menu-close").addEventListener("click", () => setMobileDrawer(false));
    $("nav-backdrop").addEventListener("click", () => setMobileDrawer(false));
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && $("sidebar-nav").classList.contains("open")) {
        setMobileDrawer(false);
      }
    });

    document.querySelectorAll("[data-close-dialog]").forEach((btn) => {
      btn.addEventListener("click", () => closeDialog(btn.dataset.closeDialog));
    });

    $("global-banner-close").addEventListener("click", hideBanner);
    $("global-retry-btn").addEventListener("click", () => {
      const fn = state.retryCallback;
      hideBanner();
      if (typeof fn === "function") fn();
    });

    document.querySelectorAll("[data-view]").forEach((link) => {
      link.addEventListener("click", (event) => {
        event.preventDefault();
        switchView(link.dataset.view);
      });
    });

    const onAuthClick = async () => {
      if (state.user) {
        if (state.clerk && typeof state.clerk.signOut === "function") {
          try {
            await state.clerk.signOut();
          } catch {
            // Continue local session cleanup
          }
        }
        handleSignOut();
        return;
      }
      if (state.clerk && typeof state.clerk.openSignIn === "function") {
        state.clerk.openSignIn();
        return;
      }
      $("auth-api-base-input").value = state.apiBase;
      openDialog("auth-dialog");
    };
    $("auth-action-btn").addEventListener("click", onAuthClick);
    $("mobile-auth-btn").addEventListener("click", onAuthClick);
    $("header-auth-btn").addEventListener("click", onAuthClick);
    $("clerk-signin-btn").addEventListener("click", () => {
      if (state.clerk && typeof state.clerk.openSignIn === "function") {
        closeDialog("auth-dialog");
        state.clerk.openSignIn();
      } else {
        setInlineMessage(
          "auth-error",
          "CLERK_PUBLISHABLE_KEY is not configured on this server yet. Add it in Vercel Project Settings -> Environment Variables, or sign in with email below.",
          false
        );
      }
    });
    $("watch-tour-btn").addEventListener("click", () => switchView("walkthrough"));

    $("auth-register-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      setInlineMessage("auth-error", "", false);
      const customBase = ($("auth-api-base-input").value || "").trim().replace(/\/+$/, "");
      if (customBase) {
        state.apiBase = customBase;
        localStorage.setItem(API_BASE_KEY, customBase);
      } else {
        state.apiBase = "";
        localStorage.removeItem(API_BASE_KEY);
      }
      try {
        const res = await apiFetch("/api/v1/auth/register", {
          method: "POST",
          suppressAuthModal: true,
          json: {
            email: $("auth-email").value.trim(),
            display_name: $("auth-name").value.trim(),
          },
        });
        state.mode = "live";
        state.token = res.access_token;
        state.user = res.user;
        sessionStorage.setItem(SESSION_TOKEN_KEY, state.token);
        setConnectionStatus(
          "good",
          "Control Plane Live",
          state.apiBase ? `Connected to ${state.apiBase}` : "PostgreSQL + S3 API connected",
          "Live API",
          "good"
        );
        closeDialog("auth-dialog");
        updateAccountUi();
        await loadOrganizationsAndProjects();
      } catch (err) {
        setInlineMessage("auth-error", err.message, true);
      }
    });

    $("auth-token-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      setInlineMessage("auth-error", "", false);
      const candidate = $("auth-bearer-input").value.trim();
      if (!candidate) return;
      state.token = candidate;
      try {
        const me = await apiFetch("/api/v1/auth/me", { suppressAuthModal: true });
        state.user = me;
        sessionStorage.setItem(SESSION_TOKEN_KEY, candidate);
        $("auth-bearer-input").value = "";
        closeDialog("auth-dialog");
        updateAccountUi();
        await loadOrganizationsAndProjects();
      } catch (err) {
        state.token = "";
        setInlineMessage("auth-error", `Token rejected: ${err.message}`, true);
      }
    });

    $("org-select").addEventListener("change", async (event) => {
      state.selectedOrgId = event.target.value;
      localStorage.setItem(SELECTED_ORG_KEY, state.selectedOrgId);
      if (state.mode === "demo") {
        renderDemoProject(state.selectedProjectId);
        return;
      }
      state.selectedProjectId = "";
      await loadOrganizationsAndProjects();
    });

    $("project-select").addEventListener("change", async (event) => {
      state.selectedProjectId = event.target.value;
      localStorage.setItem(SELECTED_PROJECT_KEY, state.selectedProjectId);
      state.selectedRunId = null;
      if (state.mode === "demo") {
        renderDemoProject(state.selectedProjectId);
        return;
      }
      $("pipeline-yaml-input").value = "";
      await loadProjectData();
    });

    $("new-org-btn").addEventListener("click", () => {
      if (state.mode === "demo") {
        showBanner("Creating persistent organizations requires the live FastAPI + PostgreSQL control plane.", "info");
        return;
      }
      if (!state.user) {
        openDialog("auth-dialog");
        return;
      }
      openDialog("org-dialog");
    });

    $("new-project-btn").addEventListener("click", () => {
      if (state.mode === "demo") {
        showBanner("Use the Project selector to switch between the two pre-loaded showcase projects.", "info");
        return;
      }
      if (!state.user) {
        openDialog("auth-dialog");
        return;
      }
      if (!state.selectedOrgId) {
        showBanner("Create or select an organization first.", "error");
        return;
      }
      openDialog("project-dialog");
    });

    $("org-create-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      setInlineMessage("org-error", "", false);
      try {
        const created = await apiFetch("/api/v1/organizations", {
          method: "POST",
          json: {
            name: $("org-name-input").value.trim(),
            slug: $("org-slug-input").value.trim().toLowerCase(),
          },
        });
        state.selectedOrgId = created.id;
        localStorage.setItem(SELECTED_ORG_KEY, created.id);
        $("org-create-form").reset();
        closeDialog("org-dialog");
        await loadOrganizationsAndProjects();
      } catch (err) {
        setInlineMessage("org-error", err.message, true);
      }
    });

    $("project-create-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      setInlineMessage("project-error", "", false);
      try {
        const created = await apiFetch("/api/v1/projects", {
          method: "POST",
          json: {
            organization_id: state.selectedOrgId,
            name: $("proj-name-input").value.trim(),
            slug: $("proj-slug-input").value.trim().toLowerCase(),
            repository_full_name: $("proj-repo-input").value.trim(),
            default_branch: $("proj-branch-input").value.trim() || "main",
          },
        });
        state.selectedProjectId = created.id;
        localStorage.setItem(SELECTED_PROJECT_KEY, created.id);
        $("project-create-form").reset();
        closeDialog("project-dialog");
        await loadOrganizationsAndProjects();
      } catch (err) {
        setInlineMessage("project-error", err.message, true);
      }
    });

    $("refresh-all-btn").addEventListener("click", () => {
      if (state.mode === "live" && state.user) {
        loadProjectData();
      } else {
        bootstrap();
      }
    });
    $("reload-runs-btn").addEventListener("click", loadProjectData);
    $("quick-trigger-btn").addEventListener("click", () => {
      switchView("pipelines");
      $("trigger-branch").focus();
    });

    $("trigger-run-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      if (state.mode === "demo") {
        const demoProj = state.demoProjectsById.get(state.selectedProjectId);
        if (!demoProj) return;
        const nextNum = Math.max(0, ...demoProj.runs.map((r) => r.run_number)) + 1;
        const trust = $("trigger-trust").value;
        const branch = $("trigger-branch").value.trim() || "main";
        const newRunId = `demo-sim-${nextNum}`;
        const newRun = {
          id: newRunId,
          run_number: nextNum,
          branch,
          commit_sha: $("trigger-sha").value.trim() || "sim7a9c",
          actor: "demo-visitor",
          trigger_event: "manual",
          trust_level: trust,
          status: "awaiting_approval",
          security_status: "passed",
          security_score: 98,
          coverage_percent: 89.2,
          gate_passed: true,
          gate_reasons: [],
          evidence_complete: true,
          created_at: new Date().toISOString(),
        };
        demoProj.runs.unshift(newRun);
        demoProj.jobs_by_run[newRunId] = [
          {
            id: `${newRunId}-j1`,
            job_key: "verify",
            name: "Lint & Security Scan",
            depends_on: [],
            environment_name: null,
            status: "passed",
            steps: [{ id: `${newRunId}-s1`, name: "Sandbox Scan", status: "passed" }],
          },
          {
            id: `${newRunId}-j2`,
            job_key: "deploy",
            name: "Deploy Production",
            depends_on: ["verify"],
            environment_name: "production",
            status: "awaiting_approval",
            steps: [{ id: `${newRunId}-s2`, name: "Awaiting Maintainer Approval", status: "pending" }],
          },
        ];
        demoProj.logs_by_step[`${newRunId}-s1`] = `[demo] trust_level=${trust}\n[demo] ${
          trust === "untrusted_fork"
            ? "0 secrets injected (untrusted fork isolation active)"
            : "Secrets injected in-memory only; log redactor verified [REDACTED]"
        }\n[demo] Security gate passed (98/100). Production job paused at manual approval gate.`;
        demoProj.logs_by_step[`${newRunId}-s2`] =
          "[demo] Click Approve on this run to simulate maintainer deployment release.";
        state.selectedRunId = newRunId;
        renderDemoProject(demoProj.id);
        showBanner(
          `Simulated DAG run #${nextNum} created in browser demo (paused at production approval gate).`,
          "success"
        );
        return;
      }

      if (!state.selectedProjectId) {
        showBanner("Select a project before triggering a run.", "error");
        return;
      }
      try {
        const run = await apiFetch(`/api/v1/projects/${state.selectedProjectId}/runs/trigger`, {
          method: "POST",
          json: {
            branch: $("trigger-branch").value.trim() || "main",
            commit_sha: $("trigger-sha").value.trim(),
            trust_level: $("trigger-trust").value,
            actor: state.user?.email || "dashboard-user",
          },
        });
        showBanner(`Triggered DAG run #${run.run_number} (${run.status}).`, "success");
        state.selectedRunId = run.id;
        await loadProjectData();
      } catch (err) {
        showBanner(`Failed to trigger run: ${err.message}`, "error");
      }
    });

    $("pipeline-config-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      if (state.mode === "demo") {
        const demoProj = state.demoProjectsById.get(state.selectedProjectId);
        const yamlText = $("pipeline-yaml-input").value.trim();
        if (!yamlText.includes("version:") || !yamlText.includes("jobs:")) {
          setInlineMessage("pipeline-config-msg", "YAML must include version: and jobs:.", true);
          return;
        }
        const nextVer = (demoProj.pipeline_configs[0]?.version || 1) + 1;
        demoProj.pipeline_configs.unshift({
          id: `demo-cfg-v${nextVer}`,
          version: nextVer,
          is_active: true,
          raw_yaml: yamlText,
        });
        setInlineMessage("pipeline-config-msg", `Validated and saved demo v${nextVer}.`, false);
        renderDemoProject(demoProj.id);
        return;
      }
      if (!state.selectedProjectId) return;
      setInlineMessage("pipeline-config-msg", "Validating YAML...", false);
      try {
        const cfg = await apiFetch(
          `/api/v1/projects/${state.selectedProjectId}/pipeline-configs`,
          {
            method: "POST",
            json: { raw_yaml: $("pipeline-yaml-input").value },
          }
        );
        setInlineMessage("pipeline-config-msg", `Saved active version v${cfg.version}.`, false);
        await loadProjectData();
      } catch (err) {
        setInlineMessage("pipeline-config-msg", err.message, true);
      }
    });

    $("log-search-input").addEventListener("input", renderFilteredLogs);
    [
      "finding-search",
      "finding-severity-filter",
      "finding-category-filter",
      "finding-status-filter",
    ].forEach((id) => {
      $(id).addEventListener("input", renderFindingsAndWaivers);
      $(id).addEventListener("change", renderFindingsAndWaivers);
    });

    $("waiver-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      setInlineMessage("waiver-error", "", false);
      const findingId = $("waiver-finding-id").value;
      const days = Math.max(1, Math.min(90, Number($("waiver-days").value || 14)));
      const expiresAt = new Date(Date.now() + days * 24 * 3600 * 1000).toISOString();

      if (state.mode === "demo") {
        const demoProj = state.demoProjectsById.get(state.selectedProjectId);
        const finding = demoProj?.findings?.find((f) => f.id === findingId);
        if (finding) {
          finding.status = "waived";
          demoProj.waivers.unshift({
            id: `demo-w-${Date.now()}`,
            finding_id: finding.id,
            fingerprint: finding.advisory_id.toLowerCase().slice(0, 12),
            approved_by: "demo-maintainer@acme-sec.dev",
            reason: $("waiver-reason").value.trim(),
            expires_at: expiresAt,
            revoked_at: null,
          });
          recalcDemoGate(demoProj);
        }
        $("waiver-form").reset();
        closeDialog("waiver-dialog");
        showBanner("Demo waiver recorded — release gate score recalculated live.", "success");
        renderDemoProject(state.selectedProjectId);
        return;
      }

      try {
        await apiFetch(`/api/v1/findings/${findingId}/waivers`, {
          method: "POST",
          json: {
            approved_by: state.user?.email || "maintainer",
            reason: $("waiver-reason").value.trim(),
            expires_at: expiresAt,
          },
        });
        $("waiver-form").reset();
        closeDialog("waiver-dialog");
        showBanner("Time-bound waiver approved and audited.", "success");
        await loadProjectData();
      } catch (err) {
        setInlineMessage("waiver-error", err.message, true);
      }
    });

    $("artifact-file-input").addEventListener("change", (event) => {
      const file = event.target.files?.[0];
      $("artifact-file-label").textContent = file
        ? `${file.name} (${formatBytes(file.size)})`
        : "Choose a report (.json, .txt, .log)";
    });

    $("artifact-upload-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      const file = $("artifact-file-input").files?.[0];
      const box = $("artifact-upload-result");
      if (!file) return;

      if (state.mode === "demo") {
        box.className = "result-box";
        box.textContent = "Computing SHA-256 and analyzing report locally in browser...";
        const buffer = await file.arrayBuffer();
        const digest = await sha256Hex(buffer);
        const text = new TextDecoder().decode(buffer);
        const analyzed = analyzeReportClientSide(text, file.name);
        const demoProj = state.demoProjectsById.get(state.selectedProjectId);
        if (demoProj) {
          demoProj.artifacts.unshift({
            id: `demo-art-${Date.now()}`,
            filename: file.name,
            size_bytes: file.size,
            sha256: digest,
            analysis_status: analyzed.status,
            analysis_score: analyzed.score,
            created_at: new Date().toISOString(),
          });
          renderDemoProject(demoProj.id);
        }
        box.className = `result-box ${pillClass(analyzed.status) === "bad" ? "bad" : "good"}`;
        box.textContent = `Local browser preview · ${file.name} · ${analyzed.status} (score: ${
          analyzed.score ?? "N/A"
        }) · ${analyzed.detail} · SHA-256: ${digest.slice(0, 16)}...`;
        $("artifact-upload-form").reset();
        $("artifact-file-label").textContent = "Choose a report (.json, .txt, .log)";
        return;
      }

      box.className = "result-box";
      box.textContent = "Uploading and analyzing artifact...";
      const formData = new FormData();
      formData.append("file", file);

      const endpoint = state.selectedProjectId
        ? `/api/v1/projects/${state.selectedProjectId}/artifacts/upload`
        : "/api/artifacts/upload";

      try {
        const res = await apiFetch(endpoint, { method: "POST", body: formData });
        const statusLabel = res?.analysis?.status || res?.analysis_status || "uploaded";
        const score = res?.analysis?.score ?? res?.analysis_score ?? "N/A";
        const sha = res?.sha256 ? res.sha256.slice(0, 16) : "verified";
        box.className = `result-box ${pillClass(statusLabel) === "bad" ? "bad" : "good"}`;
        box.textContent = `Stored ${res.filename || file.name} · status: ${statusLabel} · score: ${score} · SHA-256: ${sha}...`;
        $("artifact-upload-form").reset();
        $("artifact-file-label").textContent = "Choose a report (.json, .txt, .log)";
        if (state.selectedProjectId) {
          await loadProjectData();
        }
      } catch (err) {
        box.className = "result-box bad";
        box.textContent = `Upload failed: ${err.message}`;
      }
    });

    $("policy-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      if (state.mode === "demo") {
        const demoProj = state.demoProjectsById.get(state.selectedProjectId);
        if (demoProj) {
          demoProj.policy.max_critical = Number($("policy-max-critical").value || 0);
          demoProj.policy.max_high = Number($("policy-max-high").value || 0);
          demoProj.policy.min_coverage_percent = Number($("policy-min-coverage").value || 0);
          demoProj.policy.block_on_unknown = $("policy-block-unknown").checked;
          demoProj.policy.block_on_unfixed = $("policy-block-unfixed").checked;
          recalcDemoGate(demoProj);
          renderDemoProject(demoProj.id);
        }
        setInlineMessage("policy-msg", "Demo policy updated & gate recalculated.", false);
        return;
      }
      if (!state.selectedProjectId) return;
      setInlineMessage("policy-msg", "Saving policy...", false);
      try {
        const updated = await apiFetch(`/api/v1/projects/${state.selectedProjectId}/policy`, {
          method: "PUT",
          json: {
            max_critical: Number($("policy-max-critical").value || 0),
            max_high: Number($("policy-max-high").value || 0),
            max_medium: state.policy?.max_medium ?? null,
            max_low: state.policy?.max_low ?? null,
            min_coverage_percent: Number($("policy-min-coverage").value || 0),
            block_on_unknown: $("policy-block-unknown").checked,
            block_on_unfixed: $("policy-block-unfixed").checked,
            mandatory_scanners: state.policy?.mandatory_scanners || ["trivy", "pip-audit"],
          },
        });
        state.policy = updated;
        setInlineMessage("policy-msg", "Security policy saved.", false);
      } catch (err) {
        setInlineMessage("policy-msg", err.message, true);
      }
    });

    $("secret-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      if (state.mode === "demo") {
        const demoProj = state.demoProjectsById.get(state.selectedProjectId);
        const name = $("secret-name").value.trim().toUpperCase();
        if (demoProj && name) {
          demoProj.secrets.unshift({
            id: `demo-sec-${Date.now()}`,
            name,
            kms_key_id: "alias/sentinelci-demo-kms",
            created_by: "demo-visitor",
            updated_at: new Date().toISOString(),
          });
          $("secret-name").value = "";
          $("secret-value").value = "";
          setInlineMessage("secret-msg", "Simulated write-only secret stored (plaintext discarded).", false);
          renderDemoProject(demoProj.id);
        }
        return;
      }
      if (!state.selectedProjectId) return;
      setInlineMessage("secret-msg", "Encrypting secret...", false);
      try {
        await apiFetch(`/api/v1/projects/${state.selectedProjectId}/secrets`, {
          method: "POST",
          json: {
            name: $("secret-name").value.trim().toUpperCase(),
            value: $("secret-value").value,
          },
        });
        $("secret-name").value = "";
        $("secret-value").value = "";
        setInlineMessage("secret-msg", "Secret encrypted and stored (write-only).", false);
        await loadProjectData();
      } catch (err) {
        setInlineMessage("secret-msg", err.message, true);
      }
    });

    $("env-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      if (state.mode === "demo") {
        const demoProj = state.demoProjectsById.get(state.selectedProjectId);
        if (demoProj) {
          demoProj.environments.push({
            id: `demo-env-${Date.now()}`,
            name: $("env-name").value.trim().toLowerCase(),
            branch_pattern: $("env-branch").value.trim() || "main",
            requires_approval: $("env-approval").checked,
          });
          $("env-form").reset();
          $("env-branch").value = "main";
          $("env-approval").checked = true;
          setInlineMessage("env-msg", "Demo environment added.", false);
          renderDemoProject(demoProj.id);
        }
        return;
      }
      if (!state.selectedProjectId) return;
      setInlineMessage("env-msg", "Adding environment...", false);
      try {
        await apiFetch(`/api/v1/projects/${state.selectedProjectId}/environments`, {
          method: "POST",
          json: {
            name: $("env-name").value.trim().toLowerCase(),
            branch_pattern: $("env-branch").value.trim() || "main",
            requires_approval: $("env-approval").checked,
          },
        });
        $("env-form").reset();
        $("env-branch").value = "main";
        $("env-approval").checked = true;
        setInlineMessage("env-msg", "Environment saved.", false);
        await loadProjectData();
      } catch (err) {
        setInlineMessage("env-msg", err.message, true);
      }
    });

    $("channel-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      if (state.mode === "demo") {
        const url = $("channel-url").value.trim();
        if (!url.startsWith("https://")) {
          setInlineMessage("channel-msg", "SSRF Guard: Outbound webhook URLs must use HTTPS.", true);
          return;
        }
        const demoProj = state.demoProjectsById.get(state.selectedProjectId);
        if (demoProj) {
          demoProj.channels.push({
            id: `demo-ch-${Date.now()}`,
            channel_type: $("channel-type").value,
            name: $("channel-name").value.trim(),
            events: ["run.passed", "run.failed"],
            is_active: true,
          });
          $("channel-name").value = "";
          $("channel-url").value = "";
          setInlineMessage("channel-msg", "Demo channel added (webhook URL write-only).", false);
          renderDemoProject(demoProj.id);
        }
        return;
      }
      if (!state.selectedProjectId) return;
      setInlineMessage("channel-msg", "Encrypting webhook...", false);
      try {
        await apiFetch(
          `/api/v1/projects/${state.selectedProjectId}/notifications/channels`,
          {
            method: "POST",
            json: {
              channel_type: $("channel-type").value,
              name: $("channel-name").value.trim(),
              webhook_url: $("channel-url").value.trim(),
            },
          }
        );
        $("channel-name").value = "";
        $("channel-url").value = "";
        setInlineMessage("channel-msg", "Encrypted channel saved.", false);
        await loadProjectData();
      } catch (err) {
        setInlineMessage("channel-msg", err.message, true);
      }
    });

    $("token-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      const box = $("token-created-box");
      if (state.mode === "demo") {
        const demoProj = state.demoProjectsById.get(state.selectedProjectId);
        const name = $("token-name").value.trim();
        if (demoProj && name) {
          demoProj.tokens.unshift({
            id: `demo-tok-${Date.now()}`,
            name,
            token_prefix: "sci_demo",
            scopes: ["read", "write"],
            expires_at: new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString(),
            revoked_at: null,
          });
          $("token-name").value = "";
          box.hidden = false;
          box.className = "result-box good";
          box.textContent = "Demo token preview: sci_demo_not_a_real_credential (live tokens are SHA-256 hashed in PostgreSQL)";
          renderDemoProject(demoProj.id);
        }
        return;
      }
      try {
        const created = await apiFetch("/api/v1/auth/tokens", {
          method: "POST",
          json: {
            name: $("token-name").value.trim(),
            organization_id: state.selectedOrgId || null,
            scopes: ["read", "write"],
            expires_in_days: 30,
          },
        });
        $("token-name").value = "";
        box.hidden = false;
        box.className = "result-box good";
        box.textContent = `Copy now (shown once): ${created.plaintext_token}`;
        await loadProjectData();
      } catch (err) {
        box.hidden = false;
        box.className = "result-box bad";
        box.textContent = `Token creation failed: ${err.message}`;
      }
    });

    document.addEventListener("click", async (event) => {
      const btn = event.target.closest("[data-action]");
      if (!btn) return;
      const action = btn.dataset.action;

      try {
        if (action === "inspect-run") {
          switchView("pipelines");
          await inspectRun(btn.dataset.runId);
        } else if (action === "load-step-logs") {
          await loadStepLogs(
            btn.dataset.runId,
            btn.dataset.stepId,
            btn.dataset.stepName || "Step"
          );
        } else if (action === "cancel-run") {
          if (state.mode === "demo") {
            const demoProj = state.demoProjectsById.get(state.selectedProjectId);
            const run = demoProj?.runs?.find((r) => r.id === btn.dataset.runId);
            if (run) run.status = "cancelled";
            showBanner("Demo run cancelled.", "info");
            renderDemoProject(state.selectedProjectId);
            return;
          }
          await apiFetch(`/api/v1/runs/${btn.dataset.runId}/cancel`, { method: "POST" });
          showBanner("Pipeline run cancelled.", "success");
          await loadProjectData();
        } else if (action === "retry-run") {
          if (state.mode === "demo") {
            showBanner("Simulated retry queued — see Trigger DAG run to dispatch a fresh run.", "info");
            return;
          }
          const retried = await apiFetch(`/api/v1/runs/${btn.dataset.runId}/retry`, {
            method: "POST",
          });
          showBanner(`Queued retry run #${retried.run_number}.`, "success");
          await loadProjectData();
        } else if (action === "approve-run") {
          if (state.mode === "demo") {
            const demoProj = state.demoProjectsById.get(state.selectedProjectId);
            const run = demoProj?.runs?.find((r) => r.id === btn.dataset.runId);
            if (run) {
              run.status = "passed";
              const jobs = demoProj.jobs_by_run[run.id] || [];
              jobs.forEach((j) => {
                j.status = "passed";
                (j.steps || []).forEach((s) => {
                  s.status = "passed";
                });
              });
            }
            showBanner("Demo maintainer approval recorded — deployment stage passed.", "success");
            renderDemoProject(state.selectedProjectId);
            return;
          }
          await apiFetch(`/api/v1/runs/${btn.dataset.runId}/approve`, {
            method: "POST",
            json: {
              approver: state.user?.email || "maintainer",
              approver_role: "maintainer",
              environment_name: null,
            },
          });
          showBanner("Deployment approval recorded.", "success");
          await loadProjectData();
        } else if (action === "open-waiver") {
          $("waiver-finding-id").value = btn.dataset.findingId || "";
          $("waiver-finding-summary").textContent = `Finding: ${
            btn.dataset.findingLabel || btn.dataset.findingId
          }`;
          setInlineMessage("waiver-error", "", false);
          openDialog("waiver-dialog");
        } else if (action === "revoke-waiver") {
          if (state.mode === "demo") {
            const demoProj = state.demoProjectsById.get(state.selectedProjectId);
            const w = demoProj?.waivers?.find((x) => x.id === btn.dataset.waiverId);
            if (w) {
              w.revoked_at = new Date().toISOString();
              const f = demoProj.findings.find((x) => x.id === w.finding_id);
              if (f) f.status = "open";
              recalcDemoGate(demoProj);
            }
            showBanner("Demo waiver revoked — finding reopened and release gate updated.", "info");
            renderDemoProject(state.selectedProjectId);
            return;
          }
          await apiFetch(`/api/v1/waivers/${btn.dataset.waiverId}/revoke`, { method: "POST" });
          showBanner("Waiver revoked and finding reopened.", "success");
          await loadProjectData();
        } else if (action === "download-artifact") {
          const res = await apiFetch(
            `/api/v1/artifacts/${btn.dataset.artifactId}/download-url`
          );
          if (res?.download_url) {
            const targetUrl = apiUrl(res.download_url);
            if (res.download_url.startsWith("/api/v1/")) {
              const resp = await fetch(targetUrl, {
                headers: state.token ? { Authorization: `Bearer ${state.token}` } : {},
                credentials: state.apiBase ? "omit" : "same-origin",
              });
              if (!resp.ok) throw new Error(`Download failed (${resp.status})`);
              const blob = await resp.blob();
              const objUrl = URL.createObjectURL(blob);
              window.open(objUrl, "_blank", "noopener,noreferrer");
            } else {
              window.open(targetUrl, "_blank", "noopener,noreferrer");
            }
          }
        } else if (action === "delete-secret") {
          if (state.mode === "demo") {
            const demoProj = state.demoProjectsById.get(state.selectedProjectId);
            demoProj.secrets = demoProj.secrets.filter((s) => s.id !== btn.dataset.secretId);
            renderDemoProject(state.selectedProjectId);
            return;
          }
          await apiFetch(
            `/api/v1/projects/${state.selectedProjectId}/secrets/${btn.dataset.secretId}`,
            { method: "DELETE" }
          );
          await loadProjectData();
        } else if (action === "delete-env") {
          if (state.mode === "demo") {
            const demoProj = state.demoProjectsById.get(state.selectedProjectId);
            demoProj.environments = demoProj.environments.filter(
              (e) => e.id !== btn.dataset.envId
            );
            renderDemoProject(state.selectedProjectId);
            return;
          }
          await apiFetch(
            `/api/v1/projects/${state.selectedProjectId}/environments/${btn.dataset.envId}`,
            { method: "DELETE" }
          );
          await loadProjectData();
        } else if (action === "delete-channel") {
          if (state.mode === "demo") {
            const demoProj = state.demoProjectsById.get(state.selectedProjectId);
            demoProj.channels = demoProj.channels.filter((c) => c.id !== btn.dataset.channelId);
            renderDemoProject(state.selectedProjectId);
            return;
          }
          await apiFetch(
            `/api/v1/projects/${state.selectedProjectId}/notifications/channels/${btn.dataset.channelId}`,
            { method: "DELETE" }
          );
          await loadProjectData();
        } else if (action === "revoke-token") {
          if (state.mode === "demo") {
            const demoProj = state.demoProjectsById.get(state.selectedProjectId);
            const t = demoProj.tokens.find((x) => x.id === btn.dataset.tokenId);
            if (t) t.revoked_at = new Date().toISOString();
            renderDemoProject(state.selectedProjectId);
            return;
          }
          await apiFetch(`/api/v1/auth/tokens/${btn.dataset.tokenId}`, { method: "DELETE" });
          await loadProjectData();
        }
      } catch (err) {
        showBanner(`Action failed: ${err.message}`, "error");
      }
    });
  }

  const EXPLAINER_CHAPTERS = [
    {
      title: "Signed Git Push & DAG Scheduling",
      caption:
        "Chapter 1: GitHub pushes arrive with HMAC-SHA256 verification, replay deduplication, and schedule a dependency DAG in PostgreSQL.",
    },
    {
      title: "Pull-Only gVisor Sandbox & Redaction",
      caption:
        "Chapter 2: Stateless workers pull jobs with zero inbound ports, run steps in gVisor (--cap-drop=ALL, network=none), and scrub secrets before log upload.",
    },
    {
      title: "5-Layer DevSecOps Inspection & SBOM",
      caption:
        "Chapter 3: SAST, SCA, Container OS, Secrets, and IaC findings are normalized and deduplicated alongside a signed CycloneDX 1.5 SBOM.",
    },
    {
      title: "Fail-Closed Release Gate & Waivers",
      caption:
        "Chapter 4: Criticals, highs, missing scans, or exposed secrets block deployment by default. Non-secret findings support audited expiring waivers.",
    },
    {
      title: "Atomic Rollout & Live Telemetry",
      caption:
        "Chapter 5: Maintainer approval unlocks Helm atomic rollout verified by /readyz, Prometheus /metrics, and W3C traceparent logs.",
    },
  ];

  const explainer = (() => {
    const TOTAL_MS = 25000;
    const CHAPTER_MS = 5000;
    let timeMs = 0;
    let playing = false;
    let speed = 1.0;
    let rafId = null;
    let lastTs = 0;
    let lastChapter = -1;
    let recorder = null;

    function prefersReducedMotion() {
      return window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    }

    function easeOutCubic(t) {
      const clamped = Math.max(0, Math.min(1, t));
      return 1 - Math.pow(1 - clamped, 3);
    }

    function roundRect(ctx, x, y, w, h, r) {
      ctx.beginPath();
      ctx.moveTo(x + r, y);
      ctx.lineTo(x + w - r, y);
      ctx.quadraticCurveTo(x + w, y, x + w, y + r);
      ctx.lineTo(x + w, y + h - r);
      ctx.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
      ctx.lineTo(x + r, y + h);
      ctx.quadraticCurveTo(x, y + h, x, y + h - r);
      ctx.lineTo(x, y + r);
      ctx.quadraticCurveTo(x, y, x + r, y);
      ctx.closePath();
    }

    function drawBox(ctx, x, y, w, h, title, sub, strokeColor, fillColor) {
      roundRect(ctx, x, y, w, h, 10);
      ctx.fillStyle = fillColor || "#111821";
      ctx.fill();
      ctx.lineWidth = 1.5;
      ctx.strokeStyle = strokeColor || "#263445";
      ctx.stroke();

      ctx.fillStyle = "#eef3f8";
      ctx.font = '600 16px "Figtree", system-ui, sans-serif';
      ctx.fillText(title, x + 16, y + 30);

      if (sub) {
        ctx.fillStyle = "#9eb0c2";
        ctx.font = '400 13px "JetBrains Mono", ui-monospace, monospace';
        ctx.fillText(sub, x + 16, y + 54);
      }
    }

    function drawArrowPacket(ctx, x1, y1, x2, y2, progress, color) {
      ctx.beginPath();
      ctx.moveTo(x1, y1);
      ctx.lineTo(x2, y2);
      ctx.strokeStyle = "#263445";
      ctx.lineWidth = 2;
      ctx.stroke();

      const p = easeOutCubic(progress);
      const px = x1 + (x2 - x1) * p;
      const py = y1 + (y2 - y1) * p;

      ctx.beginPath();
      ctx.moveTo(x1, y1);
      ctx.lineTo(px, py);
      ctx.strokeStyle = color;
      ctx.lineWidth = 2.5;
      ctx.stroke();

      ctx.beginPath();
      ctx.arc(px, py, 5.5, 0, Math.PI * 2);
      ctx.fillStyle = color;
      ctx.fill();
    }

    function drawFrame() {
      const canvas = $("explainer-canvas");
      if (!canvas) return;
      const ctx = canvas.getContext("2d");
      if (!ctx) return;

      const W = 960;
      const H = 500;
      const chIdx = Math.min(4, Math.floor(timeMs / CHAPTER_MS));
      const p = (timeMs % CHAPTER_MS) / CHAPTER_MS;

      // Clean graphite background + subtle engineering grid
      ctx.fillStyle = "#070b10";
      ctx.fillRect(0, 0, W, H);
      ctx.strokeStyle = "#121a24";
      ctx.lineWidth = 1;
      for (let gx = 40; gx < W; gx += 40) {
        ctx.beginPath();
        ctx.moveTo(gx, 0);
        ctx.lineTo(gx, H);
        ctx.stroke();
      }
      for (let gy = 40; gy < H; gy += 40) {
        ctx.beginPath();
        ctx.moveTo(0, gy);
        ctx.lineTo(W, gy);
        ctx.stroke();
      }

      // Header bar inside frame
      ctx.fillStyle = "#0d131b";
      ctx.fillRect(0, 0, W, 54);
      ctx.strokeStyle = "#1b2633";
      ctx.beginPath();
      ctx.moveTo(0, 54);
      ctx.lineTo(W, 54);
      ctx.stroke();

      ctx.fillStyle = "#34d399";
      ctx.font = '700 13px "JetBrains Mono", monospace';
      ctx.fillText(`STAGE ${chIdx + 1} / 5`, 28, 32);

      ctx.fillStyle = "#eef3f8";
      ctx.font = '600 18px "Figtree", system-ui, sans-serif';
      ctx.fillText(EXPLAINER_CHAPTERS[chIdx].title, 130, 33);

      // Chapter-specific motion graphics
      if (chIdx === 0) {
        drawBox(ctx, 48, 175, 220, 120, "GitHub Repository", "git push main (9b4e2f1)", "#60a5fa");
        drawBox(
          ctx,
          365,
          165,
          240,
          140,
          "Webhook Ingress",
          "HMAC-SHA256 verified",
          p > 0.35 ? "#34d399" : "#263445",
          p > 0.35 ? "#0e221b" : "#111821"
        );
        drawBox(
          ctx,
          690,
          120,
          220,
          82,
          "Stage 1: Verify",
          "status: queued",
          p > 0.65 ? "#34d399" : "#263445"
        );
        drawBox(
          ctx,
          690,
          225,
          220,
          82,
          "Stage 2: Security",
          "needs: [verify]",
          p > 0.78 ? "#fbbf24" : "#263445"
        );
        drawBox(
          ctx,
          690,
          330,
          220,
          82,
          "Stage 3: Deploy",
          "env: production (gate)",
          "#263445"
        );

        drawArrowPacket(ctx, 268, 235, 365, 235, Math.min(1, p * 2.2), "#60a5fa");
        if (p > 0.35) {
          drawArrowPacket(ctx, 605, 210, 690, 161, (p - 0.35) * 2.2, "#34d399");
          drawArrowPacket(ctx, 605, 235, 690, 266, (p - 0.42) * 2.2, "#fbbf24");
          drawArrowPacket(ctx, 605, 265, 690, 371, (p - 0.5) * 2.2, "#9eb0c2");
        }
        ctx.fillStyle = "#9eb0c2";
        ctx.font = '400 13px "JetBrains Mono", monospace';
        ctx.fillText("X-GitHub-Delivery deduplicated in PostgreSQL (0 duplicate runs)", 48, 452);
      } else if (chIdx === 1) {
        drawBox(ctx, 48, 170, 220, 130, "Control Plane", "PostgreSQL Job Lease", "#60a5fa");
        drawBox(
          ctx,
          360,
          105,
          550,
          285,
          "Pull-Only Worker · gVisor Sandbox (runsc)",
          "uid=10001  --cap-drop=ALL  --read-only  --network=none",
          "#34d399",
          "#0c1714"
        );
        drawArrowPacket(ctx, 360, 235, 268, 235, Math.min(1, p * 2.5), "#34d399");
        ctx.fillStyle = "#34d399";
        ctx.font = '600 12px "JetBrains Mono", monospace';
        ctx.fillText("HTTPS PULL (0 inbound ports)", 202, 150);

        // Live terminal redaction inside sandbox
        roundRect(ctx, 386, 182, 498, 178, 8);
        ctx.fillStyle = "#06090d";
        ctx.fill();
        ctx.strokeStyle = "#1b2633";
        ctx.stroke();

        ctx.font = '400 13px "JetBrains Mono", monospace';
        ctx.fillStyle = "#9eb0c2";
        ctx.fillText("$ python scripts/dev.py test", 404, 214);
        ctx.fillStyle = "#34d399";
        ctx.fillText("81 passed | Coverage 89.49% (>=85% gate)", 404, 244);

        const redacted = p > 0.52;
        ctx.fillStyle = redacted ? "#34d399" : "#f87171";
        ctx.fillText(
          redacted
            ? "DEPLOY_TOKEN=[REDACTED]  (Base64/URL variants scrubbed)"
            : "DEPLOY_TOKEN=sk_live_99a4f8c1d...  [INTERCEPTING...]",
          404,
          282
        );
        ctx.fillStyle = "#60a5fa";
        ctx.fillText("Uploading gzipped step logs -> S3 (0 secret bytes leaked)", 404, 322);
      } else if (chIdx === 2) {
        const scanners = [
          ["Semgrep", "SAST (SARIF)", "#60a5fa"],
          ["pip-audit", "SCA Dependencies", "#34d399"],
          ["Trivy OS", "Container Image", "#34d399"],
          ["Gitleaks", "Secrets (0-tolerance)", "#f87171"],
          ["Trivy IaC", "Terraform / K8s", "#fbbf24"],
        ];
        scanners.forEach(([name, desc, col], idx) => {
          const y = 84 + idx * 74;
          drawBox(ctx, 48, y, 250, 58, name, desc, col);
          drawArrowPacket(
            ctx,
            298,
            y + 29,
            515,
            245,
            Math.max(0, Math.min(1, (p - idx * 0.08) * 1.9)),
            col
          );
        });

        drawBox(
          ctx,
          515,
          140,
          395,
          210,
          "Unified Normalizer & Provenance",
          "CVE <-> GHSA <-> PYSEC alias deduplication",
          p > 0.55 ? "#34d399" : "#263445",
          p > 0.55 ? "#0e221b" : "#111821"
        );
        ctx.fillStyle = "#eef3f8";
        ctx.font = '500 14px "JetBrains Mono", monospace';
        ctx.fillText("• CycloneDX 1.5 SBOM generated", 536, 232);
        ctx.fillText("• SHA256SUMS.txt checksum manifest", 536, 264);
        ctx.fillText("• ECDSA P-256 + Cosign attestation", 536, 296);
        ctx.fillText("• Single shared sentinelci_core scorer", 536, 328);
      } else if (chIdx === 3) {
        // Left: Fail-Closed Blocked
        drawBox(
          ctx,
          48,
          104,
          410,
          310,
          "Blocked Release (Payments API)",
          "FAIL-CLOSED · Score 52/100",
          "#f87171",
          "#1f1114"
        );
        ctx.font = '500 14px "JetBrains Mono", monospace';
        ctx.fillStyle = "#f87171";
        ctx.fillText("✖ 1 Exposed Secret (zero-tolerance)", 70, 206);
        ctx.fillText("✖ 1 High SQLi SAST finding", 70, 238);
        ctx.fillText("✖ 1 High urllib3 CVE", 70, 270);
        ctx.fillStyle = "#eef3f8";
        ctx.fillText("-> Downstream deploy job SKIPPED", 70, 322);
        ctx.fillStyle = "#9eb0c2";
        ctx.fillText("Missing or corrupt scans also block.", 70, 360);

        // Right: Allowed / Waived
        const active = p > 0.35;
        drawBox(
          ctx,
          502,
          104,
          410,
          310,
          "Verified Release (Control Plane)",
          "ALLOWED · Score 100/100",
          active ? "#34d399" : "#263445",
          active ? "#0e221b" : "#111821"
        );
        ctx.font = '500 14px "JetBrains Mono", monospace';
        ctx.fillStyle = "#34d399";
        ctx.fillText("✓ 0 Critical / 0 High / 0 Secrets", 524, 206);
        ctx.fillText("✓ 89.49% Test Coverage (>=85%)", 524, 238);
        ctx.fillStyle = "#fbbf24";
        ctx.fillText("• 1 Low IaC finding (14d audited waiver)", 524, 270);
        ctx.fillStyle = "#eef3f8";
        ctx.fillText("-> Ready for maintainer deploy approval", 524, 322);
        ctx.fillStyle = "#9eb0c2";
        ctx.fillText("Waivers auto-expire & are revocable.", 524, 360);
      } else {
        drawBox(ctx, 48, 130, 235, 110, "Maintainer Approval", "RBAC: maintainer+", "#34d399", "#0e221b");
        drawBox(
          ctx,
          355,
          130,
          255,
          110,
          "Helm Atomic Rollout",
          "maxUnavailable=0 + rollback",
          p > 0.3 ? "#60a5fa" : "#263445"
        );
        drawBox(
          ctx,
          680,
          130,
          232,
          110,
          "Live Health & Smoke",
          "/readyz 200 · CSP/HSTS OK",
          p > 0.6 ? "#34d399" : "#263445",
          p > 0.6 ? "#0e221b" : "#111821"
        );

        drawArrowPacket(ctx, 283, 185, 355, 185, Math.min(1, p * 2.5), "#34d399");
        if (p > 0.3) {
          drawArrowPacket(ctx, 610, 185, 680, 185, (p - 0.3) * 2.5, "#60a5fa");
        }

        // Animated Prometheus metric pulse bar at bottom
        roundRect(ctx, 48, 285, 864, 155, 10);
        ctx.fillStyle = "#0d131b";
        ctx.fill();
        ctx.strokeStyle = "#1b2633";
        ctx.stroke();

        ctx.fillStyle = "#9eb0c2";
        ctx.font = '600 13px "JetBrains Mono", monospace';
        ctx.fillText("PROMETHEUS /metrics · W3C traceparent · CIRCUIT BREAKERS CLOSED", 68, 315);

        ctx.beginPath();
        const wavePts = 42;
        const visiblePts = Math.max(2, Math.floor(wavePts * Math.min(1, p * 1.15)));
        for (let i = 0; i < visiblePts; i++) {
          const x = 68 + (i / (wavePts - 1)) * 820;
          const y = 392 - Math.sin(i * 0.45 + p * 6) * 18 - (i / wavePts) * 22;
          if (i === 0) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        }
        ctx.strokeStyle = "#34d399";
        ctx.lineWidth = 2.5;
        ctx.stroke();
      }

      // Sync UI text/timeline
      const secNow = Math.floor(timeMs / 1000);
      $("explainer-timecode").textContent = `00:${String(secNow).padStart(2, "0")} / 00:25`;
      $("explainer-seek").value = String(Math.floor(timeMs));

      if (chIdx !== lastChapter) {
        lastChapter = chIdx;
        $("explainer-caption").textContent = EXPLAINER_CHAPTERS[chIdx].caption;
        document.querySelectorAll(".chapter-card").forEach((card) => {
          const active = Number(card.dataset.chapter) === chIdx;
          card.classList.toggle("active", active);
        });
      }
    }

    function tick(now) {
      if (!playing) return;
      if (!lastTs) lastTs = now;
      const dt = Math.min(100, now - lastTs) * speed;
      lastTs = now;
      timeMs = (timeMs + dt) % TOTAL_MS;
      drawFrame();
      rafId = requestAnimationFrame(tick);
    }

    function setPlaying(next) {
      playing = next;
      $("explainer-play-btn").textContent = playing ? "Pause" : "Play";
      if (playing) {
        lastTs = 0;
        rafId = requestAnimationFrame(tick);
      } else if (rafId !== null) {
        cancelAnimationFrame(rafId);
        rafId = null;
      }
    }

    function start() {
      drawFrame();
      if (!prefersReducedMotion() && !playing) {
        setPlaying(true);
      } else {
        $("explainer-play-btn").textContent = playing ? "Pause" : "Play";
      }
    }

    function pauseIfHidden() {
      if (playing && !recorder) {
        setPlaying(false);
      }
    }

    function jumpChapter(index) {
      timeMs = Math.max(0, Math.min(4, index)) * CHAPTER_MS + 100;
      lastChapter = -1;
      drawFrame();
    }

    function exportWebmVideo() {
      const canvas = $("explainer-canvas");
      const btn = $("explainer-record-btn");
      if (!canvas || typeof canvas.captureStream !== "function" || typeof MediaRecorder === "undefined") {
        showBanner("Browser video export (MediaRecorder) is not supported in this browser.", "error");
        return;
      }
      if (recorder && recorder.state === "recording") {
        recorder.stop();
        return;
      }

      const chunks = [];
      const stream = canvas.captureStream(30);
      const mimeType = MediaRecorder.isTypeSupported("video/webm;codecs=vp9")
        ? "video/webm;codecs=vp9"
        : "video/webm";
      recorder = new MediaRecorder(stream, { mimeType });
      recorder.ondataavailable = (e) => {
        if (e.data && e.data.size > 0) chunks.push(e.data);
      };
      recorder.onstop = () => {
        const blob = new Blob(chunks, { type: "video/webm" });
        const url = URL.createObjectURL(blob);
        $("explainer-recorded-video").src = url;
        $("explainer-download-link").href = url;
        $("explainer-recording-wrap").hidden = false;
        btn.textContent = "Export .webm video";
        recorder = null;
        showBanner("Walkthrough video exported (.webm) — play or download below.", "success");
      };

      timeMs = 0;
      lastChapter = -1;
      speed = 1.0;
      $("explainer-speed-btn").textContent = "1.0x";
      setPlaying(true);
      recorder.start();
      btn.textContent = "Recording 25s... (Stop)";
      setTimeout(() => {
        if (recorder && recorder.state === "recording") {
          recorder.stop();
        }
      }, TOTAL_MS + 250);
    }

    function wire() {
      $("explainer-play-btn").addEventListener("click", () => setPlaying(!playing));
      $("explainer-replay-btn").addEventListener("click", () => {
        timeMs = 0;
        lastChapter = -1;
        setPlaying(true);
        drawFrame();
      });
      $("explainer-seek").addEventListener("input", (event) => {
        timeMs = Number(event.target.value || 0);
        lastChapter = -1;
        drawFrame();
      });
      $("explainer-speed-btn").addEventListener("click", () => {
        speed = speed === 1.0 ? 1.5 : 1.0;
        $("explainer-speed-btn").textContent = `${speed.toFixed(1)}x`;
      });
      $("explainer-record-btn").addEventListener("click", exportWebmVideo);
      $("explainer-chapters").addEventListener("click", (event) => {
        const card = event.target.closest("[data-chapter]");
        if (!card) return;
        jumpChapter(Number(card.dataset.chapter || 0));
      });
    }

    return { wire, start, pauseIfHidden };
  })();

  document.addEventListener("DOMContentLoaded", () => {
    wireEvents();
    explainer.wire();
    const initialHash = window.location.hash.replace(/^#(view-)?/, "");
    switchView(VIEW_TITLES[initialHash] ? initialHash : "overview");
    bootstrap();
  });
})();

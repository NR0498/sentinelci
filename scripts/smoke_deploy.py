"""Post-deployment smoke, readiness, auth-boundary, and security-header verifier."""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from typing import Any

import requests


@dataclass
class SmokeReport:
    passed: bool
    checks: list[dict[str, Any]] = field(default_factory=list)
    failures: list[str] = field(default_factory=list)


def verify_deployment(
    base_url: str,
    *,
    require_https: bool = False,
    session: Any | None = None,
    timeout_seconds: int = 10,
) -> SmokeReport:
    base = base_url.rstrip("/")
    http = session or requests.Session()
    checks: list[dict[str, Any]] = []
    failures: list[str] = []

    if require_https and not base.lower().startswith("https://"):
        failures.append(f"Expected HTTPS base URL, got: {base}")

    def _get(path: str, headers: dict[str, str] | None = None) -> Any:
        url = f"{base}{path}" if isinstance(http, requests.Session) else path
        kwargs: dict[str, Any] = {"headers": headers or {}}
        if isinstance(http, requests.Session):
            kwargs["timeout"] = timeout_seconds
        return http.get(url, **kwargs)

    # 1. /healthz liveness
    r_health = _get("/healthz")
    ok_health = r_health.status_code == 200 and r_health.json().get("status") == "alive"
    checks.append({"check": "healthz", "status": r_health.status_code, "ok": ok_health})
    if not ok_health:
        failures.append(f"/healthz failed ({r_health.status_code})")

    # 2. /readyz dependency readiness
    r_ready = _get("/readyz")
    ready_body = r_ready.json() if r_ready.status_code == 200 else {}
    ok_ready = r_ready.status_code == 200 and ready_body.get("database") == "connected"
    checks.append({"check": "readyz", "status": r_ready.status_code, "ok": ok_ready})
    if not ok_ready:
        failures.append(f"/readyz failed ({r_ready.status_code}: {ready_body})")

    # 3. /dashboard availability & strict security headers
    r_dash = _get("/dashboard")
    hdrs = {k.lower(): v for k, v in r_dash.headers.items()}
    csp = hdrs.get("content-security-policy", "")
    headers_ok = (
        r_dash.status_code == 200
        and "default-src 'self'" in csp
        and "script-src 'self'" in csp
        and hdrs.get("x-frame-options") == "DENY"
        and hdrs.get("x-content-type-options") == "nosniff"
        and "x-request-id" in hdrs
        and "traceparent" in hdrs
    )
    if require_https and "strict-transport-security" not in hdrs:
        headers_ok = False
    checks.append({"check": "dashboard_security_headers", "ok": headers_ok})
    if not headers_ok:
        failures.append("Dashboard missing required security/tracing headers")

    # 4. Protected API deny-by-default check (unauthenticated must return 401)
    r_unauth = _get("/api/v1/projects")
    auth_ok = r_unauth.status_code == 401
    checks.append({"check": "deny_by_default_auth", "status": r_unauth.status_code, "ok": auth_ok})
    if not auth_ok:
        failures.append(
            f"/api/v1/projects expected 401 unauthenticated, got {r_unauth.status_code}"
        )

    # 5. Untrusted CORS origin must not receive wildcard or reflected origin
    r_cors = _get("/healthz", headers={"Origin": "https://evil.attacker.invalid"})
    acao = {k.lower(): v for k, v in r_cors.headers.items()}.get(
        "access-control-allow-origin", ""
    )
    cors_ok = acao not in {"*", "https://evil.attacker.invalid"}
    checks.append({"check": "strict_cors", "ok": cors_ok})
    if not cors_ok:
        failures.append(f"Unsafe Access-Control-Allow-Origin header: {acao}")

    return SmokeReport(passed=len(failures) == 0, checks=checks, failures=failures)


def main(argv: list[str] | None = None) -> int:  # pragma: no cover
    parser = argparse.ArgumentParser(description="SentinelCI post-deploy smoke verifier.")
    parser.add_argument("--base-url", required=True, help="Target deployment base URL.")
    parser.add_argument("--require-https", action="store_true")
    args = parser.parse_args(argv)

    report = verify_deployment(args.base_url, require_https=args.require_https)
    for item in report.checks:
        state = "PASS" if item["ok"] else "FAIL"
        print(f"[{state}] {item['check']}")
    if not report.passed:
        for err in report.failures:
            print(f"ERROR: {err}")
        return 1
    print("All deployment smoke checks passed.")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

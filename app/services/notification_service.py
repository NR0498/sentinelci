import hashlib
import hmac
import ipaddress
import json
import socket
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse

import requests

from app.observability.metrics import METRICS
from app.observability.resilience import CircuitBreaker, CircuitBreakerOpenError


class SSRFBlockedError(ValueError):
    """Raised when an outbound webhook URL violates HTTPS or non-private IP rules."""


class NotificationDeliveryError(RuntimeError):
    """Raised when webhook delivery fails after exhausting retries."""


def _is_blocked_ip(ip_str: str) -> bool:
    addr = ipaddress.ip_address(ip_str)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def validate_webhook_url(
    url: str,
    resolver: Callable[[str], list[str]] | None = None,
) -> str:
    cleaned = (url or "").strip()
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() != "https":
        raise SSRFBlockedError("Outbound webhook URLs must use HTTPS.")
    if not parsed.hostname:
        raise SSRFBlockedError("Outbound webhook URL must include a valid hostname.")
    if parsed.username or parsed.password:
        raise SSRFBlockedError("Outbound webhook URL must not contain credentials.")

    host = parsed.hostname.strip().lower()
    if host in {"localhost", "localhost.localdomain"} or host.endswith(".local"):
        raise SSRFBlockedError(f"Blocked internal webhook hostname: '{host}'.")

    # Direct IP literal check.
    try:
        ipaddress.ip_address(host)
        ip_list = [host]
    except ValueError:
        if resolver is not None:
            ip_list = resolver(host)
        else:
            try:
                infos = socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)
                ip_list = list({info[4][0] for info in infos})
            except socket.gaierror as exc:
                raise SSRFBlockedError(
                    f"Could not resolve webhook hostname '{host}': {exc}"
                ) from exc

    if not ip_list:
        raise SSRFBlockedError(f"Hostname '{host}' resolved to no IP addresses.")

    for ip_str in ip_list:
        if _is_blocked_ip(ip_str):
            raise SSRFBlockedError(
                f"Blocked outbound webhook destination resolving to restricted IP {ip_str}."
            )

    return cleaned


def build_discord_payload(result: dict[str, Any]) -> dict[str, Any]:
    run = result["run"]
    security = result["security"]
    counts = security["counts"]
    color = 0x2ECC71 if security["status"] == "passed" else 0xE74C3C
    top_findings = security.get("findings", [])[:5]
    findings_text = (
        "\n".join(
            f"{item['id']} | {item['package']} {item['installed_version']} "
            f"| fix: {item['fixed_version']}"
            for item in top_findings
        )
        or "No known vulnerabilities reported."
    )
    return {
        "username": "SentinelCI",
        "allowed_mentions": {"parse": []},
        "embeds": [
            {
                "title": (
                    f"Pipeline {security['status'].upper()}: "
                    f"{result['project']['name']}"
                ),
                "url": run.get("url") or None,
                "color": color,
                "description": (
                    "Automated result generated from raw test, dependency, "
                    "and container scan evidence."
                ),
                "fields": [
                    {
                        "name": "Run",
                        "value": (
                            f"Branch: `{run['branch']}`\n"
                            f"Commit: `{run['commit']}`\n"
                            f"Actor: `{run['actor']}`"
                        ),
                        "inline": True,
                    },
                    {
                        "name": "Security",
                        "value": (
                            f"Score: **{security['score']}/100**\n"
                            f"Critical: **{counts['critical']}**\n"
                            f"High: **{counts['high']}**"
                        ),
                        "inline": True,
                    },
                    {
                        "name": "Quality",
                        "value": (
                            f"Coverage: **{result['quality']['coverage_percent']}%**\n"
                            f"Tests: **{result['quality']['tests_status']}**\n"
                            f"Lint: **{result['quality']['lint_status']}**"
                        ),
                        "inline": True,
                    },
                    {
                        "name": "Top findings",
                        "value": findings_text[:1024],
                        "inline": False,
                    },
                ],
                "footer": {
                    "text": "SentinelCI evidence-based DevSecOps pipeline"
                },
                "timestamp": result["generated_at"],
            }
        ],
    }


def build_slack_payload(result: dict[str, Any]) -> dict[str, Any]:
    run = result["run"]
    security = result["security"]
    counts = security["counts"]
    status_word = security["status"].upper()
    return {
        "text": (
            f"SentinelCI Pipeline {status_word}: {result['project']['name']} "
            f"(Score {security['score']}/100, Branch {run['branch']}, Commit {run['commit']})"
        ),
        "blocks": [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"Pipeline {status_word}: {result['project']['name']}",
                },
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Branch:* `{run['branch']}`"},
                    {"type": "mrkdwn", "text": f"*Commit:* `{run['commit']}`"},
                    {
                        "type": "mrkdwn",
                        "text": f"*Security Score:* {security['score']}/100",
                    },
                    {
                        "type": "mrkdwn",
                        "text": (
                            f"*Findings:* {counts['critical']}C / {counts['high']}H"
                        ),
                    },
                ],
            },
        ],
    }


def build_channel_payload(channel_type: str, result: dict[str, Any]) -> dict[str, Any]:
    if channel_type == "discord":
        return build_discord_payload(result)
    if channel_type == "slack":
        return build_slack_payload(result)
    return {"event": "pipeline.completed", "result": result}


def deliver_webhook(
    url: str,
    payload: dict[str, Any],
    signing_secret: str | None = None,
    max_attempts: int = 3,
    base_backoff_seconds: float = 0.5,
    session: requests.Session | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    resolver: Callable[[str], list[str]] | None = None,
    breaker: CircuitBreaker | None = None,
) -> dict[str, Any]:
    safe_url = validate_webhook_url(url, resolver=resolver)
    raw_body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if signing_secret:
        sig = hmac.new(
            signing_secret.encode("utf-8"), raw_body, hashlib.sha256
        ).hexdigest()
        headers["X-SentinelCI-Signature-256"] = f"sha256={sig}"

    http = session or requests.Session()
    last_error = "Unknown delivery failure"

    for attempt in range(1, max_attempts + 1):
        if breaker is not None:
            try:
                breaker.before_call()
            except CircuitBreakerOpenError as exc:
                raise NotificationDeliveryError(str(exc)) from exc
        try:
            resp = http.post(
                safe_url,
                data=raw_body,
                headers=headers,
                timeout=15,
                allow_redirects=False,
            )
            if 200 <= resp.status_code < 300:
                if breaker is not None:
                    breaker.record_success()
                return {"delivered": True, "status_code": resp.status_code, "attempts": attempt}
            if resp.status_code in {301, 302, 303, 307, 308}:
                raise SSRFBlockedError(
                    f"Blocked HTTP redirect ({resp.status_code}) on outbound webhook."
                )
            retryable = resp.status_code == 429 or resp.status_code >= 500
            last_error = f"HTTP {resp.status_code}"
            if retryable and breaker is not None:
                breaker.record_failure()
            if not retryable or attempt == max_attempts:
                break
        except SSRFBlockedError:
            raise
        except requests.RequestException as exc:
            last_error = str(exc)
            if breaker is not None:
                breaker.record_failure()
            if attempt == max_attempts:
                break

        METRICS.record_outbound_retry("webhook")
        sleep_fn(base_backoff_seconds * (2 ** (attempt - 1)))

    raise NotificationDeliveryError(
        f"Webhook delivery failed after {max_attempts} attempt(s): {last_error}"
    )

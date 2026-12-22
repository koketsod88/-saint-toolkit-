from __future__ import annotations
from core.evidence import attach_evidence

import socket
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlparse


def _normalize_url(target: str) -> str:
    raw = target.strip()
    if not raw.startswith(("http://", "https://")):
        return f"https://{raw}"
    return raw


def check_api_posture(target: str, timeout: int = 6) -> list[dict[str, Any]]:
    """Non-destructive API posture probe: CORS reflection, auth challenges, and rate-limit cues."""
    url = _normalize_url(target)
    parsed = urlparse(url)
    host = parsed.hostname
    if not host:
        return []

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        socket.getaddrinfo(host, port)
    except socket.gaierror:
        return []

    findings: list[dict[str, Any]] = []
    probe_origin = "https://saint-cors-check.invalid"
    headers = {
        "User-Agent": "SAINT-Toolkit/1.0",
        "Origin": probe_origin,
    }

    resp_headers: dict[str, str] = {}
    status_code: int | None = None

    for method in ("OPTIONS", "GET"):
        req = urllib.request.Request(url, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                resp_headers = {k.lower(): v.strip() for k, v in resp.headers.items()}
                status_code = resp.status
                break
        except urllib.error.HTTPError as e:
            resp_headers = {k.lower(): v.strip() for k, v in e.headers.items()}
            status_code = e.code
            if method == "OPTIONS" and e.code in (405, 501):
                continue
            break
        except Exception:
            if method == "OPTIONS":
                continue
            return findings

    if status_code is None:
        return findings

    # 1. CORS origin reflection / wildcard-with-credentials check
    acao = resp_headers.get("access-control-allow-origin", "")
    acac = resp_headers.get("access-control-allow-credentials", "").lower()
    if acao == probe_origin and acac == "true":
        findings.append({
            "severity": "Medium",
            "category": "Permissive CORS Origin Reflection With Credentials",
            "endpoint": url,
            "status": f"Confirmed (HTTP {status_code}; ACAO reflected + ACAC=true)",
            "cve": "N/A",
            "cwe": "CWE-942",
            "impact": "Arbitrary origins can make credentialed cross-origin API requests if cookies or bearer tokens are accepted.",
            "remediation": "Replace dynamic Origin reflection with a strict allowlist and avoid Access-Control-Allow-Credentials: true on broad routes.",
        })
    elif acao == "*":
        findings.append({
            "severity": "Info",
            "category": "Wildcard CORS Policy Observed",
            "endpoint": url,
            "status": f"Observed (HTTP {status_code}; Access-Control-Allow-Origin: *)",
            "cve": "N/A",
            "cwe": "CWE-942",
            "impact": "Publicly readable cross-origin responses are permitted; verify no sensitive or session-bound data is returned.",
            "remediation": "Confirm wildcard CORS is intentional for public endpoints and restrict authenticated APIs to trusted origins.",
        })

    # 2. Missing WWW-Authenticate header on 401 responses
    if status_code == 401 and "www-authenticate" not in resp_headers:
        findings.append({
            "severity": "Low",
            "category": "Missing WWW-Authenticate Challenge on 401",
            "endpoint": url,
            "status": f"Confirmed (HTTP {status_code})",
            "cve": "N/A",
            "cwe": "CWE-287",
            "impact": "Clients and gateways lack a standard authentication scheme challenge on unauthorized API calls.",
            "remediation": "Return an explicit WWW-Authenticate header (e.g., Bearer) on HTTP 401 responses.",
        })

    # 3. Rate-limit telemetry (inventory / hardening cue)
    has_rate_headers = any(
        k in resp_headers
        for k in ("retry-after", "x-ratelimit-limit", "x-ratelimit-remaining", "ratelimit-limit")
    )
    if status_code == 429 or has_rate_headers:
        rl_summary = ", ".join(
            f"{k}={resp_headers[k]}"
            for k in ("retry-after", "x-ratelimit-limit", "x-ratelimit-remaining", "ratelimit-limit")
            if k in resp_headers
        ) or f"HTTP {status_code}"
        findings.append({
            "severity": "Info",
            "category": "API Rate-Limiting Telemetry",
            "endpoint": url,
            "status": f"Observed ({rl_summary})",
            "cve": "N/A",
            "cwe": "N/A",
            "impact": "Edge or gateway throttling signals are present on this API endpoint.",
            "remediation": "Keep burst/quota policies tuned and verify fail-closed behavior under sustained load.",
        })

    return attach_evidence(findings, "api_probe", target, status_code=status_code if "status_code" in locals() else None)

from core.reporting_hygiene import header_specific_impact
from core.evidence import attach_evidence
import ssl
import urllib.error
import urllib.request
from urllib.parse import urlparse

FINGERPRINT_HEADERS = (
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "server",
)

SECURITY_HEADERS = {
    "strict-transport-security": (
        "Strict-Transport-Security (HSTS)",
        "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` on HTTPS responses.",
    ),
    "content-security-policy": (
        "Content-Security-Policy (CSP)",
        "Define a restrictive CSP header to mitigate XSS and unauthorized script injection.",
    ),
    "x-content-type-options": (
        "X-Content-Type-Options",
        "Set `X-Content-Type-Options: nosniff` to prevent MIME-type sniffing.",
    ),
    "x-frame-options": (
        "X-Frame-Options",
        "Set `X-Frame-Options: DENY` or `SAMEORIGIN` (or CSP `frame-ancestors`) to prevent clickjacking.",
    ),
    "referrer-policy": (
        "Referrer-Policy",
        "Set `Referrer-Policy: strict-origin-when-cross-origin` or stricter.",
    ),
}


def _normalize_url(target: str) -> str:
    raw = target.strip()
    if not raw.startswith(("http://", "https://")):
        return f"https://{raw}"
    return raw


def check_security_headers(target: str, timeout: int = 6) -> list[dict]:
    url = _normalize_url(target)
    findings = []

    headers = None
    status_code = None
    ctx = ssl.create_default_context()
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "SAINT-Toolkit/1.0"})

    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            status_code = resp.status
    except urllib.error.HTTPError as e:
        headers = {k.lower(): v for k, v in e.headers.items()}
        status_code = e.code
    except Exception:
        return findings

    # 1. Tech-stack fingerprinting headers (AI-recon exposure)
    for hdr in FINGERPRINT_HEADERS:
        val = headers.get(hdr)
        if not val:
            continue
        findings.append({
            "severity": "Info",
            "category": f"Tech-Stack Fingerprinting Header ({hdr})",
            "endpoint": url,
            "status": f"Exposed (HTTP {status_code}: {hdr}: {val})",
            "cve": "N/A",
            "cwe": "CWE-200",
            "impact": "Exposes framework or proxy metadata that accelerates automated and AI-assisted reconnaissance.",
            "remediation": f"Strip or normalize the '{hdr}' header at the edge gateway (Envoy/Istio, NGINX, or WAF) and disable framework banners.",
        })

    # 2. Bundle missing security headers into ONE clean hardening row
    is_https = urlparse(url).scheme == "https"
    missing = []
    for key, (label, _fix) in SECURITY_HEADERS.items():
        if key == "strict-transport-security" and not is_https:
            continue
        if key not in headers:
            missing.append(label)

    if missing:
        findings.append({
            "severity": "Low",
            "category": "Missing HTTP Security Headers",
            "endpoint": url,
            "status": f"Confirmed (HTTP {status_code}; {len(missing)} missing)",
            "cve": "N/A",
            "cwe": "CWE-693",
            "impact": "; ".join(header_specific_impact(h) for h in missing) if missing else "No missing defense-in-depth headers.",
            "remediation": "Apply standard security headers at the reverse proxy/gateway: "
            + " ".join(SECURITY_HEADERS[k][1] for k in SECURITY_HEADERS if SECURITY_HEADERS[k][0] in missing),
        })

    return attach_evidence(findings, "header_probe", target, status_code=status_code if "status_code" in locals() else None)

from core.reporting_hygiene import clean_evidence_string, partition_findings_for_report
#!/usr/bin/env python3
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import re
import socket
import ssl
from typing import Literal, Optional
from urllib.parse import urljoin, urlparse
import httpx

Severity = Literal["Critical", "High", "Medium", "Low", "Informational"]
Confidence = Literal["Confirmed", "Heuristic", "Needs Manual Verification"]
TriageStatus = Literal["Open", "Remediated", "False Positive", "Accepted Baseline"]

SEVERITY_WEIGHTS: dict[Severity, float] = {
    "Critical": 4.0, "High": 2.5, "Medium": 1.2, "Low": 0.4, "Informational": 0.0,
}

CORE_SECURITY_HEADERS = [
    "Content-Security-Policy", "Strict-Transport-Security", "X-Frame-Options",
    "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy",
]

@dataclass
class Finding:
    finding_id: str
    title: str
    target: str
    endpoint: str
    severity: Severity
    cwe: str
    cve: Optional[str] = None
    confidence: Confidence = "Confirmed"
    status: TriageStatus = "Open"
    evidence: str = ""
    impact: str = ""
    remediation: str = ""
    verification_cmd: str = ""
    tags: list[str] = field(default_factory=list)

def calculate_risk_score(findings: list[Finding], env_multiplier: float = 0.75) -> tuple[float, str]:
    active = [f for f in findings if f.status == "Open" and f.severity != "Informational"]
    score = round(min(10.0, sum(SEVERITY_WEIGHTS[f.severity] for f in active) * env_multiplier * 1.25), 1)
    rating = "HIGH" if score >= 7.0 else "MEDIUM" if score >= 4.0 else "LOW" if score > 0.0 else "MINIMAL"
    return score, rating

def _parse_csp_directives(csp_value: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in csp_value.split(";"):
        tokens = part.strip().split()
        if tokens:
            directives[tokens[0].lower()] = tokens[1:]
    return directives

def _audit_csp(csp_value: str, base_url: str, path: str, url: str, start_idx: int) -> list[Finding]:
    findings, idx = [], start_idx
    directives = _parse_csp_directives(csp_value)
    script_src = directives.get("script-src", directives.get("default-src", []))
    if "'unsafe-eval'" in script_src:
        findings.append(Finding(f"SAINT-{idx:03d}", "Weak CSP ('unsafe-eval')", base_url, path, "Medium", "CWE-693",
            evidence=f"Allows 'unsafe-eval': {csp_value[:240]}", impact="Weakens XSS mitigation via dynamic evaluation.",
            remediation="Remove 'unsafe-eval' from script-src.", verification_cmd=f'curl -sI "{url}" | grep -i "Content-Security-Policy"', tags=["headers", "csp"]))
        idx += 1
    if "'unsafe-inline'" in script_src and "'strict-dynamic'" not in script_src and not any(
        t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for t in script_src
    ):
        findings.append(Finding(f"SAINT-{idx:03d}", "Weak CSP ('unsafe-inline' Without Nonce/Hash)", base_url, path, "Medium", "CWE-693",
            evidence=f"Allows 'unsafe-inline': {csp_value[:240]}", impact="Permits inline script execution if HTML injection occurs.",
            remediation="Use nonces or SHA-256 hashes instead of 'unsafe-inline'.", verification_cmd=f'curl -sI "{url}" | grep -i "Content-Security-Policy"', tags=["headers", "csp"]))
        idx += 1
    if "frame-ancestors" not in directives:
        findings.append(Finding(f"SAINT-{idx:03d}", "CSP Missing 'frame-ancestors'", base_url, path, "Low", "CWE-1021",
            evidence=f"frame-ancestors absent on {path}.", impact="Relies only on X-Frame-Options for clickjacking defense.",
            remediation="Add frame-ancestors 'none' or 'self'.", verification_cmd=f'curl -sI "{url}" | grep -i "Content-Security-Policy"', tags=["headers", "csp"]))
        idx += 1
    return findings

def _audit_hsts(hsts_value: str, base_url: str, path: str, url: str, start_idx: int) -> list[Finding]:
    findings, idx = [], start_idx
    lower = hsts_value.lower()
    m = re.search(r"max-age\s*=\s*(\d+)", lower)
    max_age = int(m.group(1)) if m else 0
    if max_age < 31536000:
        findings.append(Finding(f"SAINT-{idx:03d}", "HSTS Short max-age (< 1 Year)", base_url, path, "Low", "CWE-319",
            evidence=f"Strict-Transport-Security: {hsts_value}", impact="Short HSTS lifetime narrows SSL-downgrade protection.",
            remediation="Set max-age>=31536000.", verification_cmd=f'curl -sI "{url}" | grep -i "Strict-Transport-Security"', tags=["headers", "tls"]))
        idx += 1
    if "includesubdomains" not in lower:
        findings.append(Finding(f"SAINT-{idx:03d}", "HSTS Missing 'includeSubDomains'", base_url, path, "Low", "CWE-319",
            evidence=f"Strict-Transport-Security: {hsts_value}", impact="Subdomains are not covered by HSTS pinning.",
            remediation="Append '; includeSubDomains' to Strict-Transport-Security.", verification_cmd=f'curl -sI "{url}" | grep -i "Strict-Transport-Security"', tags=["headers", "tls"]))
        idx += 1
    return findings

def audit_tls_certificate(base_url: str, timeout: float = 10.0) -> list[Finding]:
    parsed = urlparse(base_url)
    if parsed.scheme != "https" or not parsed.hostname:
        return []
    host, port = parsed.hostname, parsed.port or 443
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ssl.create_default_context().wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                proto = ssock.version() or "unknown"
                not_after = cert.get("notAfter", "") if cert else ""
                days_left = (datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).days if not_after else None
                if days_left is not None and days_left <= 14:
                    return [Finding("SAINT-000", "TLS Certificate Expiring Soon", base_url, f"tls://{host}:{port}",
                        "High" if days_left <= 3 else "Medium", "CWE-298",
                        evidence=f"Expires in {days_left}d ({not_after}), proto={proto}", impact="Service/TLS outage risk.",
                        remediation="Renew certificate promptly.", verification_cmd=f'echo | openssl s_client -servername {host} -connect {host}:{port} 2>/dev/null | openssl x509 -noout -dates', tags=["tls"])]
                return [Finding("SAINT-000", "TLS Certificate & Protocol Baseline", base_url, f"tls://{host}:{port}",
                    "Informational", "CWE-000", status="Accepted Baseline",
                    evidence=f"Protocol={proto} | Expires={not_after or 'N/A'} ({days_left if days_left is not None else '?'}d left)",
                    impact="TLS certificate chain validated.", remediation="Keep automated renewal active.",
                    verification_cmd=f'echo | openssl s_client -servername {host} -connect {host}:{port} 2>/dev/null | openssl x509 -noout -dates', tags=["tls", "baseline"])]
    except ssl.SSLCertVerificationError as exc:
        return [Finding("SAINT-000", "TLS Certificate Verification Failure", base_url, f"tls://{host}:{port}",
            "High", "CWE-295", evidence=str(exc), impact="Certificate trust/hostname validation failed.",
            remediation="Fix certificate chain or hostname match.", verification_cmd=f'openssl s_client -servername {host} -connect {host}:{port} </dev/null', tags=["tls"])]
    except (OSError, TimeoutError):
        return []

def check_http_to_https_redirect(base_url: str, timeout: float = 10.0) -> list[Finding]:
    parsed = urlparse(base_url)
    if parsed.scheme != "https" or not parsed.netloc:
        return []
    http_url = f"http://{parsed.netloc}/"
    try:
        with httpx.Client(follow_redirects=False, timeout=timeout) as client:
            resp = client.get(http_url)
        loc = resp.headers.get("location", "")
        if resp.status_code not in (301, 302, 307, 308) or not loc.lower().startswith("https://"):
            return [Finding("SAINT-000", "Cleartext HTTP Lacks Immediate HTTPS Redirect", base_url, http_url,
                "Medium", "CWE-319", evidence=f"HTTP {resp.status_code} -> {loc or 'none'}",
                impact="Cleartext traffic may occur before HTTPS upgrade.", remediation="Return 301/308 to https:// on port 80.",
                verification_cmd=f'curl -sI "{http_url}" | grep -iE "^(HTTP/|Location:)"', tags=["tls"])]
    except httpx.RequestError:
        pass
    return []

def _audit_cors_and_methods(client: httpx.Client, base_url: str, path: str, url: str, start_idx: int) -> list[Finding]:
    findings, idx = [], start_idx
    try:
        r = client.get(url, headers={"Origin": "https://evil.example"})
        acao = r.headers.get("access-control-allow-origin", "")
        acac = r.headers.get("access-control-allow-credentials", "").lower()
        if acao == "*" and acac == "true":
            findings.append(Finding(f"SAINT-{idx:03d}", "Wildcard CORS Origin With Credentials", base_url, path, "High", "CWE-942",
                evidence=f"ACAO={acao}, ACAC={acac}", impact="Allows credentialed cross-origin access from any origin.",
                remediation="Use an explicit origin allowlist.", verification_cmd=f'curl -si -H "Origin: https://evil.example" "{url}" | grep -i "access-control-"', tags=["cors"]))
            idx += 1
        elif acao == "https://evil.example":
            findings.append(Finding(f"SAINT-{idx:03d}", "Reflected Arbitrary CORS Origin", base_url, path, "High" if acac == "true" else "Medium", "CWE-942",
                evidence=f"Reflected Origin ({acac or 'false'})", impact="Untrusted origins may read cross-origin responses.",
                remediation="Enforce strict Origin allowlisting.", verification_cmd=f'curl -si -H "Origin: https://evil.example" "{url}" | grep -i "access-control-"', tags=["cors"]))
            idx += 1
    except httpx.RequestError:
        pass
    try:
        opt = client.options(url)
        allow = opt.headers.get("allow", "") or opt.headers.get("access-control-allow-methods", "")
        risky = [m.strip().upper() for m in allow.split(",") if m.strip().upper() in ("PUT", "DELETE", "TRACE", "CONNECT")]
        if risky:
            findings.append(Finding(f"SAINT-{idx:03d}", "Potentially Risky HTTP Methods Advertised", base_url, path, "Low", "CWE-749",
                confidence="Heuristic", evidence=f"Methods ({allow}) include {', '.join(risky)}",
                impact="Unrestricted write or diagnostic methods increase attack surface.", remediation="Restrict unused HTTP methods.",
                verification_cmd=f'curl -si -X OPTIONS "{url}" | grep -iE "^(Allow:|Access-Control-Allow-Methods:)"', tags=["methods"]))
            idx += 1
    except httpx.RequestError:
        pass
    return findings

def run_http_security_checks(
    base_url: str, paths: list[str], timeout: float = 10.0, custom_headers: Optional[dict[str, str]] = None,
    check_cleartext_upgrade: bool = True, check_tls_cert: bool = True, check_cors_methods: bool = True,
) -> list[Finding]:
    findings: list[Finding] = []
    if check_tls_cert:
        findings.extend(audit_tls_certificate(base_url, timeout=timeout))
    if check_cleartext_upgrade:
        findings.extend(check_http_to_https_redirect(base_url, timeout=timeout))
    idx = len(findings) + 1
    req_headers = {"User-Agent": "SAINT-Toolkit-VAPT/2.1"}
    if custom_headers:
        req_headers.update(custom_headers)

    with httpx.Client(follow_redirects=False, timeout=timeout, verify=True, headers=req_headers) as client:
        for path in paths:
            url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
            try:
                resp = client.get(url)
            except httpx.RequestError as exc:
                findings.append(Finding(f"SAINT-{idx:03d}", "Endpoint Unreachable", base_url, path, "Informational", "CWE-000",
                    evidence=str(exc), remediation="Verify reachability and TLS.", tags=["connectivity"]))
                idx += 1
                continue
            headers = {k.lower(): v for k, v in resp.headers.items()}
            for bh in ("X-Powered-By", "X-AspNet-Version", "X-Runtime"):
                if resp.headers.get(bh):
                    findings.append(Finding(f"SAINT-{idx:03d}", f'Banner Disclosure via "{bh}"', base_url, path, "Low", "CWE-200",
                        evidence=f"{bh}: {resp.headers[bh]}", impact="Exposes runtime/framework details.",
                        remediation=f"Remove {bh} header.", verification_cmd=f'curl -sI "{url}" | grep -i "{bh}"', tags=["headers"]))
                    idx += 1
            if resp.status_code in (301, 302, 307, 308) and len(resp.content) > 1024:
                snippet = re.sub(r"\s+", " ", resp.text[:280]).strip()
                findings.append(Finding(f"SAINT-{idx:03d}", "Large Redirect Body", base_url, path, "Medium", "CWE-200",
                    evidence=f"HTTP {resp.status_code} ({len(resp.content)}B): {snippet}", impact="May leak route/RSC data before auth.",
                    remediation="Enforce auth prior to rendering redirect bodies.", verification_cmd=f'curl -so /dev/null -w "%{{http_code}} %{{size_download}}\\n" "{url}"', tags=["redirect"]))
                idx += 1
            if "text/html" in headers.get("content-type", "") or resp.status_code in (200, 307):
                for hdr in CORE_SECURITY_HEADERS:
                    if hdr.lower() not in headers:
                        findings.append(Finding(f"SAINT-{idx:03d}", f"Missing {hdr} Header", base_url, path,
                            "Medium" if hdr == "Content-Security-Policy" else "Low", "CWE-693",
                            evidence=f"{hdr} absent on HTTP {resp.status_code} for {path}.", impact="Reduces browser-enforced defense-in-depth.",
                            remediation=f"Emit {hdr} header.", verification_cmd=f'curl -sI "{url}" | grep -i "{hdr}"', tags=["headers"]))
                        idx += 1
                if "content-security-policy" in headers:
                    cf = _audit_csp(headers["content-security-policy"], base_url, path, url, idx)
                    findings.extend(cf); idx += len(cf)
                if url.startswith("https://") and "strict-transport-security" in headers:
                    hf = _audit_hsts(headers["strict-transport-security"], base_url, path, url, idx)
                    findings.extend(hf); idx += len(hf)
                xcto = headers.get("x-content-type-options", "")
                if xcto and xcto.strip().lower() != "nosniff":
                    findings.append(Finding(f"SAINT-{idx:03d}", "Invalid X-Content-Type-Options", base_url, path, "Low", "CWE-693",
                        evidence=xcto, impact="Allows MIME sniffing.", remediation="Set X-Content-Type-Options: nosniff.",
                        verification_cmd=f'curl -sI "{url}" | grep -i "X-Content-Type-Options"', tags=["headers"]))
                    idx += 1
                xfo = headers.get("x-frame-options", "")
                if xfo and xfo.strip().upper() not in ("DENY", "SAMEORIGIN"):
                    findings.append(Finding(f"SAINT-{idx:03d}", "Weak X-Frame-Options", base_url, path, "Low", "CWE-1021",
                        evidence=xfo, impact="Weak clickjacking protection.", remediation="Set DENY or SAMEORIGIN.",
                        verification_cmd=f'curl -sI "{url}" | grep -i "X-Frame-Options"', tags=["headers"]))
                    idx += 1
            if check_cors_methods and resp.status_code < 500:
                mf = _audit_cors_and_methods(client, base_url, path, url, idx)
                findings.extend(mf); idx += len(mf)
            for c_line in (resp.headers.get_list("set-cookie") if hasattr(resp.headers, "get_list") else []):
                cname = c_line.split("=", 1)[0].strip()
                attrs = [a.strip().lower() for a in c_line.split(";")[1:]]
                samesite = next((a.split("=", 1)[1] for a in attrs if a.startswith("samesite=")), None)
                if url.startswith("https://") and "secure" not in attrs:
                    findings.append(Finding(f"SAINT-{idx:03d}", "Cookie Missing Secure Flag", base_url, path, "Medium", "CWE-614",
                        evidence=f"{cname}: {c_line}", impact="Cookie lacks Secure flag over HTTPS.", remediation="Add Secure flag.",
                        verification_cmd=f'curl -sI "{url}" | grep -i "Set-Cookie"', tags=["cookies"]))
                    idx += 1
                if "httponly" not in attrs:
                    findings.append(Finding(f"SAINT-{idx:03d}", "Cookie Missing HttpOnly Flag", base_url, path, "Low", "CWE-1004",
                        evidence=f"{cname}: {c_line}", impact="Accessible to client scripts.", remediation="Add HttpOnly flag.",
                        verification_cmd=f'curl -sI "{url}" | grep -i "Set-Cookie"', tags=["cookies"]))
                    idx += 1
                if samesite not in ("strict", "lax"):
                    findings.append(Finding(f"SAINT-{idx:03d}", "Cookie Missing/Weak SameSite", base_url, path, "Low", "CWE-1275",
                        evidence=f"{cname} SameSite={samesite or 'unset'}", impact="Weak CSRF cookie attribute.", remediation="Set SameSite=Lax or Strict.",
                        verification_cmd=f'curl -sI "{url}" | grep -i "Set-Cookie"', tags=["cookies"]))
                    idx += 1
    for i, f in enumerate(findings, start=1):
        f.finding_id = f"SAINT-{i:03d}"
    return findings

def diff_scans(previous: list[Finding], current: list[Finding]) -> dict[str, list[Finding]]:
    key = lambda f: (f.endpoint.lower(), f.title.lower(), f.cwe.upper())
    prev_map = {key(f): f for f in previous if f.status == "Open"}
    curr_map = {key(f): f for f in current if f.status == "Open"}
    return {
        "new": [curr_map[k] for k in curr_map if k not in prev_map],
        "persistent": [curr_map[k] for k in curr_map if k in prev_map],
        "remediated": [prev_map[k] for k in prev_map if k not in curr_map],
    }

def build_markdown_report(target: str, findings: list[Finding], prev_findings: list[Finding] | None = None, env_multiplier: float = 0.75) -> str:
    score, rating = calculate_risk_score(findings, env_multiplier=env_multiplier)
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    counts = {s: sum(1 for f in findings if f.status == "Open" and f.severity == s) for s in ["Critical", "High", "Medium", "Low", "Informational"]}
    lines = [
        "# SAINT-Toolkit Enterprise VAPT Report",
        f"**Target:** `{target}` | **Generated:** {generated_at} | **Overall Risk:** **{score}/10.0 ({rating})**",
        "",
        "## 1. Executive Summary",
        f"- **Open Findings:** Critical: {counts['Critical']} | High: {counts['High']} | Medium: {counts['Medium']} | Low: {counts['Low']} | Info: {counts['Informational']}",
        "",
    ]
    if prev_findings is not None:
        delta = diff_scans(prev_findings, findings)
        lines += ["## 2. Scan-over-Scan Delta", f"- New: {len(delta['new'])} | Persistent: {len(delta['persistent'])} | Remediated: {len(delta['remediated'])}", ""]
    lines.append("## 3. Findings, Evidence & Remediation")
    for f in findings:
        lines += [
            f"### {f.finding_id} — {f.title} ({f.severity})",
            f"- **Endpoint:** `{f.endpoint}` | **CWE:** `{f.cwe}` | **Confidence:** {f.confidence} | **Status:** {f.status}",
            f"- **Evidence:** `{f.evidence}`",
            f"- **Impact:** {f.impact}",
            f"- **Remediation:** {f.remediation}",
        ]
        if f.verification_cmd:
            lines += ["- **Verification:**", "  ```bash", f"  {f.verification_cmd}", "  ```"]
        lines.append("")
    return "\n".join(lines)

def save_scan_json(path: str, findings: list[Finding]) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump([f.__dict__ for f in findings], fh, indent=2)

def build_executive_pdf_html(
    target: str,
    findings: list[Finding],
    prev_findings: list[Finding] | None = None,
    env_multiplier: float = 0.75,
) -> str:
    _raw_findings = list(findings or [])
    _actionable_findings, _inventory_findings = partition_findings_for_report(_raw_findings)
    _normalized_findings = []
    for _f in _actionable_findings:
        if isinstance(_f, dict):
            _ev = _f.get("evidence")
            if isinstance(_ev, str):
                _f = {**_f, "evidence": clean_evidence_string(_ev)}
            _normalized_findings.append(
                Finding(
                    finding_id=str(_f.get("finding_id") or _f.get("id") or "SAINT-NORM"),
                    title=str(_f.get("title") or _f.get("category") or "Finding"),
                    target=str(_f.get("target") or target),
                    endpoint=str(_f.get("endpoint") or target),
                    severity=str(_f.get("severity") or "Informational"),
                    cwe=str(_f.get("cwe") or "N/A"),
                    status=str(_f.get("status") or "Open"),
                    evidence=str(_f.get("evidence") or ""),
                    impact=str(_f.get("impact") or ""),
                    remediation=str(_f.get("remediation") or ""),
                    verification_cmd=str(_f.get("verification_cmd") or ""),
                )
            )
        else:
            if isinstance(getattr(_f, "evidence", None), str):
                try:
                    _f.evidence = clean_evidence_string(_f.evidence)
                except Exception:
                    pass
            _normalized_findings.append(_f)
    findings = _normalized_findings
    score, rating = calculate_risk_score(findings, env_multiplier=env_multiplier)
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    counts = {
        s: sum(1 for f in findings if f.status == "Open" and f.severity == s)
        for s in ["Critical", "High", "Medium", "Low", "Informational"]
    }
    delta_html = ""
    if prev_findings is not None:
        delta = diff_scans(prev_findings, findings)
        delta_html = f"<p><strong>Delta:</strong> New {len(delta['new'])} | Persistent {len(delta['persistent'])} | Remediated {len(delta['remediated'])}</p>"

    rows_html = "".join(
        f"<tr><td><strong>{f.finding_id}</strong></td><td>{f.severity}</td><td>{f.title} ({f.cwe})</td><td>{f.endpoint}</td><td>{f.status}</td></tr>"
        for f in findings
    )
    cards_html = "".join(
        f"<div style='border:1px solid #d1d5db;padding:10px;margin-top:10px;border-radius:6px;'>"
        f"<h3>{f.finding_id} — {f.title} [{f.severity}]</h3>"
        f"<p><strong>Endpoint:</strong> {f.endpoint} | <strong>CWE:</strong> {f.cwe} | <strong>Status:</strong> {f.status}</p>"
        f"<p><strong>Evidence:</strong> {f.evidence}</p>"
        f"<p><strong>Impact:</strong> {f.impact or 'See technical evidence.'}</p>"
        f"<p><strong>Remediation:</strong> {f.remediation}</p>"
        + (f"<pre>{f.verification_cmd}</pre>" if f.verification_cmd else "")
        + "</div>"
        for f in findings
    )
    return (
        f"<html><body style='font-family:Arial,sans-serif;margin:24px;'>"
        f"<h1 style='color:#1b365d;'>SAINT-Toolkit Executive VAPT Report</h1>"
        f"<p><strong>Target:</strong> {target} | <strong>Generated:</strong> {generated_at} | <strong>Risk:</strong> {score}/10.0 ({rating})</p>"
        f"<p><strong>Open Counts:</strong> Critical {counts['Critical']} | High {counts['High']} | Medium {counts['Medium']} | Low {counts['Low']} | Info {counts['Informational']}</p>"
        f"{delta_html}"
        f"<h2>Findings Summary</h2><table border='1' cellspacing='0' cellpadding='6' style='width:100%;border-collapse:collapse;'>"
        f"<tr><th>ID</th><th>Severity</th><th>Finding</th><th>Endpoint</th><th>Status</th></tr>{rows_html}</table>"
        f"<h2>Technical Findings</h2>{cards_html}</body></html>"
    )

def export_executive_pdf(
    pdf_path: str,
    target: str,
    findings: list[Finding],
    prev_findings: list[Finding] | None = None,
    env_multiplier: float = 0.75,
    ai_brief: str | None = None,
) -> bool:
    try:
        import weasyprint
    except ImportError:
        return False
    html = build_executive_pdf_html(target, findings, prev_findings=prev_findings, env_multiplier=env_multiplier)
    if ai_brief:
        import html as _html
        from core.ai_brief import redact_text
        safe_brief = _html.escape(redact_text(str(ai_brief))).replace("\n", "<br/>")
        brief_box = (
            '<div style="border:1px solid #4a5568;background:#f7fafc;padding:10px 12px;margin:12px 0;border-radius:4px;">'
            '<strong>AI Executive Brief (Local Redacted Telemetry)</strong><br/>' + safe_brief + '</div>'
        )
        if "</body>" in html:
            html = html.replace("</body>", brief_box + "</body>", 1)
        else:
            html = html + brief_box
    weasyprint.HTML(string=html).write_pdf(pdf_path)
    return True

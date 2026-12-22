from core.evidence import attach_evidence
import socket
import ssl
import urllib.error
import urllib.request
from urllib.parse import urlparse


def _extract_host(target: str) -> str:
    raw = target.strip()
    if not raw.startswith(("http://", "https://")):
        raw = f"http://{raw}"
    return urlparse(raw).hostname or target.strip()


def check_transport_security(target: str, timeout: int = 6) -> list[dict]:
    host = _extract_host(target)
    findings = []

    # 0. Verify DNS resolution first so resolver failures aren't misclassified as TLS flaws
    try:
        socket.getaddrinfo(host, 443)
    except socket.gaierror as e:
        return [{
            "severity": "Info",
            "category": "DNS Resolution Telemetry",
            "endpoint": host,
            "status": f"Unresolved ({e})",
            "cve": "N/A",
            "cwe": "N/A",
            "impact": "Target hostname could not be resolved during the transport probe; TLS posture could not be verified.",
            "remediation": "Verify DNS/VPN/resolver connectivity and re-run the transport check before reporting TLS findings.",
        }]

    # 1. Active TLS handshake check on 443
    tls_ok = False
    tls_error = None
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                _ = ssock.getpeercert()
                tls_ok = True
    except ssl.SSLCertVerificationError as e:
        tls_error = f"TLS certificate verification failed: {e.verify_message}"
    except (ssl.SSLError, ConnectionRefusedError, TimeoutError, OSError) as e:
        tls_error = f"TLS handshake failed on port 443: {e}"

    if not tls_ok:
        findings.append({
            "severity": "Medium",
            "category": "HTTPS Unavailable / TLS Handshake Failure",
            "endpoint": f"https://{host}:443",
            "status": "Confirmed",
            "cve": "N/A",
            "cwe": "CWE-319",
            "impact": f"Clients cannot establish a verified encrypted connection ({tls_error}). Traffic may fall back to cleartext HTTP, enabling interception or tampering.",
            "remediation": "Deploy a valid, trusted TLS certificate on port 443, enforce TLS 1.2+/1.3, and verify firewall/reverse-proxy routing.",
        })

    # 2. Check if HTTP (port 80) redirects to HTTPS or serves cleartext
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    opener = urllib.request.build_opener(_NoRedirect)
    try:
        req = urllib.request.Request(f"http://{host}/", method="GET", headers={"User-Agent": "SAINT-Toolkit/1.0"})
        with opener.open(req, timeout=timeout) as resp:
            if 200 <= resp.status < 300:
                findings.append({
                    "severity": "Medium" if not tls_ok else "Low",
                    "category": "Cleartext HTTP Served Without HTTPS Redirect",
                    "endpoint": f"http://{host}/",
                    "status": f"Confirmed (HTTP {resp.status})",
                    "cve": "N/A",
                    "cwe": "CWE-319",
                    "impact": "The site serves content directly over unencrypted HTTP without redirecting visitors to HTTPS.",
                    "remediation": "Configure a permanent 301/308 redirect from HTTP (port 80) to HTTPS (port 443) and enable HSTS.",
                })
    except urllib.error.HTTPError as e:
        loc = (e.headers.get("Location") or "").lower()
        if e.code in (301, 302, 307, 308) and loc.startswith("https://"):
            pass
    except Exception:
        pass

    return attach_evidence(findings, "tls_probe", target, status_code=status_code if "status_code" in locals() else None)

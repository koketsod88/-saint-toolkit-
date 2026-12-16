import httpx
import saint_vapt_core as core


class _DummyResponse:
    def __init__(self, status_code=200, headers=None, content=b"<html>ok</html>"):
        self.status_code = status_code
        self.headers = httpx.Headers(headers or {})
        self.content = content
        self.text = content.decode("utf-8", errors="replace")


class _DummyClient:
    def __init__(self, *args, **kwargs):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def get(self, url, headers=None):
        if (headers or {}).get("Origin") == "https://evil.example":
            return _DummyResponse(
                200,
                headers={
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Credentials": "true",
                },
            )
        return _DummyResponse(
            200,
            headers={
                "Content-Type": "text/html",
                "X-Powered-By": "Express",
                "Set-Cookie": "sid=abc123; Path=/",
            },
        )

    def options(self, url):
        return _DummyResponse(204, headers={"Allow": "GET, POST, TRACE"})


def test_http_checks_detect_headers_cors_methods_and_cookies(monkeypatch):
    monkeypatch.setattr(core, "audit_tls_certificate", lambda *a, **kw: [])
    monkeypatch.setattr(core, "check_http_to_https_redirect", lambda *a, **kw: [])
    monkeypatch.setattr(core.httpx, "Client", _DummyClient)

    findings = core.run_http_security_checks("https://example.test", ["/"], check_tls_cert=False, check_cleartext_upgrade=False)
    titles = [f.title for f in findings]

    assert any("Wildcard CORS Origin With Credentials" in t for t in titles)
    assert any("Potentially Risky HTTP Methods Advertised" in t for t in titles)
    assert any("X-Powered-By" in t for t in titles)
    assert any("Cookie Missing Secure Flag" in t for t in titles)
    assert any("Cookie Missing HttpOnly Flag" in t for t in titles)
    assert any("Cookie Missing/Weak SameSite" in t for t in titles)

import socket
import urllib.error
from email.message import Message
from unittest.mock import patch

from core.header_probe import check_security_headers
from core.tls_probe import check_transport_security


def test_tls_probe_dns_failure_is_info():
    with patch("core.tls_probe.socket.getaddrinfo", side_effect=socket.gaierror(-3, "Temporary failure in name resolution")):
        results = check_transport_security("www.elaws.gov.bw")
    assert len(results) == 1
    assert results[0]["severity"] == "Info"
    assert results[0]["category"] == "DNS Resolution Telemetry"
    assert results[0]["cwe"] == "N/A"


def test_header_probe_detects_fingerprint_and_missing_headers():
    hdrs = Message()
    hdrs["X-Powered-By"] = "Express"
    hdrs["Server"] = "istio-envoy"

    err = urllib.error.HTTPError(
        url="https://example.test/api/v1/test",
        code=404,
        msg="Not Found",
        hdrs=hdrs,
        fp=None,
    )
    with patch("core.header_probe.urllib.request.urlopen", side_effect=err):
        results = check_security_headers("https://example.test/api/v1/test")

    categories = [r["category"] for r in results]
    assert "Tech-Stack Fingerprinting Header (x-powered-by)" in categories
    assert "Tech-Stack Fingerprinting Header (server)" in categories
    assert "Missing HTTP Security Headers" in categories

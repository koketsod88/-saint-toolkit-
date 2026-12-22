import socket
import urllib.error
from email.message import Message
from unittest.mock import patch

from core.api_probe import check_api_posture


def test_api_probe_cors_reflection_with_credentials():
    hdrs = Message()
    hdrs["Access-Control-Allow-Origin"] = "https://saint-cors-check.invalid"
    hdrs["Access-Control-Allow-Credentials"] = "true"

    err = urllib.error.HTTPError(
        url="https://api.example.test/v1/items",
        code=200,
        msg="OK",
        hdrs=hdrs,
        fp=None,
    )
    with patch("core.api_probe.socket.getaddrinfo", return_value=[(socket.AF_INET, 1, 6, "", ("93.184.216.34", 443))]), \
         patch("core.api_probe.urllib.request.urlopen", side_effect=err):
        res = check_api_posture("https://api.example.test/v1/items")

    assert len(res) == 1
    assert res[0]["severity"] == "Medium"
    assert res[0]["cwe"] == "CWE-942"


def test_api_probe_401_missing_www_authenticate_and_rate_limit():
    hdrs = Message()
    hdrs["X-RateLimit-Limit"] = "100"
    hdrs["Retry-After"] = "30"

    err = urllib.error.HTTPError(
        url="https://api.example.test/v1/auth",
        code=401,
        msg="Unauthorized",
        hdrs=hdrs,
        fp=None,
    )
    with patch("core.api_probe.socket.getaddrinfo", return_value=[(socket.AF_INET, 1, 6, "", ("93.184.216.34", 443))]), \
         patch("core.api_probe.urllib.request.urlopen", side_effect=err):
        res = check_api_posture("https://api.example.test/v1/auth")

    cats = {r["category"] for r in res}
    assert "Missing WWW-Authenticate Challenge on 401" in cats
    assert "API Rate-Limiting Telemetry" in cats

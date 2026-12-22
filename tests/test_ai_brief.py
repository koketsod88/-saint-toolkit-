from pathlib import Path
from core.ai_brief import build_redacted_payload, generate_ai_brief, redact_text


def test_redact_text_masks_sensitive_tokens():
    raw = "Authorization: Bearer secret123 Cookie: sid=abc token=xyz"
    cleaned = redact_text(raw)
    assert "secret123" not in cleaned
    assert "abc" not in cleaned
    assert "xyz" not in cleaned
    assert "[REDACTED]" in cleaned


def test_build_redacted_payload_filters_not_observed_and_caps():
    findings = [
        {"severity": "Info", "category": "Cookie Check", "status": "Not Observed"},
        {"severity": "Medium", "category": "CORS Reflection", "status": "Confirmed", "endpoint": "https://api.test"},
    ]
    payload = build_redacted_payload("https://api.test", 1.5, "MEDIUM", findings, chains=[])
    assert len(payload["findings"]) == 1
    assert payload["findings"][0]["category"] == "CORS Reflection"


def test_generate_ai_brief_returns_none_when_ollama_unreachable():
    res = generate_ai_brief(
        target_url="https://api.test",
        risk_score=0.0,
        rating="INFO",
        findings=[],
        ollama_url="http://127.0.0.1:1/api/generate",
        timeout=1,
    )
    assert res is None


def test_export_executive_pdf_accepts_ai_brief(monkeypatch, tmp_path):
    import saint_vapt_core

    captured = {}

    class _FakeHTML:
        def __init__(self, string=None, **kwargs):
            captured["html"] = string

        def write_pdf(self, target):
            Path(target).write_bytes(b"%PDF-1.4\n")

    fake_weasy = type("FakeWeasy", (), {"HTML": _FakeHTML})
    monkeypatch.setitem(__import__("sys").modules, "weasyprint", fake_weasy)

    out_pdf = tmp_path / "brief.pdf"
    ok = saint_vapt_core.export_executive_pdf(
        str(out_pdf),
        "https://example.test",
        [],
        env_multiplier=0.75,
        ai_brief="Authorization: Bearer topsecret\n- Priority: Harden HSTS",
    )
    assert ok is True
    assert out_pdf.exists()
    assert "AI Executive Brief (Local Redacted Telemetry)" in captured["html"]
    assert "topsecret" not in captured["html"]


def test_generate_ai_brief_mocks_ollama_200_and_redacts_output(monkeypatch):
    import io
    import json
    from unittest.mock import patch
    import urllib.request

    monkeypatch.setenv("REDACT_SECRETS", "true")

    captured = {}

    class _FakeResponse:
        status = 200

        def __init__(self, payload: dict):
            self._raw = json.dumps(payload).encode("utf-8")

        def read(self) -> bytes:
            return self._raw

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

    def _fake_urlopen(req, timeout=20):
        captured["url"] = req.full_url
        captured["body"] = json.loads(req.data.decode("utf-8"))
        return _FakeResponse({
            "model": "qwen3:4b",
            "response": (
                "- Posture: Moderate risk.\n"
                "- Priority: Rotate Authorization: Bearer live_token_999 and Cookie: sid=secret_sid.\n"
                "- Verify: Re-check after token=leaked_val is revoked."
            ),
        })

    findings = [
        {
            "severity": "Medium",
            "category": "Auth Header Exposure",
            "endpoint": "https://api.test/v1/session?token=query_secret",
            "status": "Confirmed",
            "cwe": "CWE-200",
            "evidence": {"probe": "api_probe", "detail": "Authorization: Bearer req_secret"},
        }
    ]

    with patch.object(urllib.request, "urlopen", side_effect=_fake_urlopen):
        brief = generate_ai_brief(
            target_url="https://api.test",
            risk_score=4.5,
            rating="MEDIUM",
            findings=findings,
            chains=[],
            model="qwen3:4b",
        )

    assert captured["url"].endswith("/api/generate")
    assert captured["body"]["model"] == "qwen3:4b"
    assert "req_secret" not in json.dumps(captured["body"])
    assert "query_secret" not in json.dumps(captured["body"])

    assert brief is not None
    assert "live_token_999" not in brief
    assert "secret_sid" not in brief
    assert "leaked_val" not in brief
    assert "[REDACTED]" in brief

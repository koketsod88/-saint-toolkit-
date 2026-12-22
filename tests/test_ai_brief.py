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

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import core.dispatcher as dispatcher
import core.reporter as reporter


def test_has_unresolved_dns_detects_telemetry():
    findings = [
        {
            "severity": "Info",
            "category": "DNS Resolution Telemetry",
            "endpoint": "app.uat.letshego.com",
            "status": "Unresolved ([Errno -2] Name or service not known)",
        }
    ]
    assert reporter._has_unresolved_dns(findings) is True
    assert reporter._has_unresolved_dns([]) is False


def test_unauthenticated_pipeline_suppresses_clean_fallback_on_dns_failure(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SAINT_ACTIVE_PROBES", "0")
    captured = {}

    def _fake_dns(_url):
        return [
            {
                "severity": "Info",
                "category": "DNS Resolution Telemetry",
                "endpoint": "app.uat.letshego.com",
                "status": "Unresolved ([Errno -2] Name or service not known)",
            }
        ]

    def _fake_report(*args, **kwargs):
        captured["findings"] = kwargs.get("findings") if "findings" in kwargs else (args[1] if len(args) > 1 else [])

    monkeypatch.setattr(dispatcher, "check_security_headers", lambda _url: [])
    monkeypatch.setattr(dispatcher, "check_transport_security", _fake_dns)
    monkeypatch.setattr(dispatcher, "check_api_posture", lambda _url: [])
    monkeypatch.setattr(dispatcher, "sync_and_generate_report", _fake_report)

    dispatcher.run_unauthenticated_pipeline("https://app.uat.letshego.com/login?locale=en")
    findings = captured.get("findings", [])
    assert not any(f.get("category") == "Perimeter Posture Verified" for f in findings)
    assert any(f.get("category") == "DNS Resolution Telemetry" for f in findings)

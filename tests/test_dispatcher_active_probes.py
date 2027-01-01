import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import core.dispatcher as dispatcher


def test_active_probes_enabled_parsing(monkeypatch):
    for val in ("1", "true", "TRUE", "yes", "on"):
        monkeypatch.setenv("SAINT_ACTIVE_PROBES", val)
        assert dispatcher._active_probes_enabled() is True

    for val in ("", "0", "false", "no", "off"):
        monkeypatch.setenv("SAINT_ACTIVE_PROBES", val)
        assert dispatcher._active_probes_enabled() is False


def test_unauthenticated_pipeline_skips_nmap_and_nikto_when_disabled(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SAINT_ACTIVE_PROBES", "0")
    calls = []

    def _fake_run(*args, **kwargs):
        calls.append(args)
        raise AssertionError("subprocess.run should not be called when active probes are disabled")

    monkeypatch.setattr(subprocess, "run", _fake_run)
    monkeypatch.setattr(dispatcher, "discover_hidden_assets", lambda _url: [])
    monkeypatch.setattr(dispatcher, "sync_and_generate_report", lambda **kwargs: None)

    findings = dispatcher.run_unauthenticated_pipeline("http://httpbin.org/get")
    assert calls == []
    assert any(f.get("category") == "Perimeter Posture Verified" for f in findings)


def test_credentialed_pipeline_skips_discovery_when_disabled(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SAINT_ACTIVE_PROBES", "0")
    called = {"discovery": False}

    def _fake_discovery(_url):
        called["discovery"] = True
        return []

    monkeypatch.setattr(dispatcher, "discover_hidden_assets", _fake_discovery)
    monkeypatch.setattr(dispatcher, "sync_and_generate_report", lambda **kwargs: None)

    findings = dispatcher.run_credentialed_pipeline("http://httpbin.org/get", "user", "secret")
    assert called["discovery"] is False
    assert any("Cookie" in f.get("category", "") for f in findings)

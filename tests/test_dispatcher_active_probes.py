import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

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
    captured = {}

    def _fake_run(*args, **kwargs):
        calls.append(args)
        raise AssertionError("subprocess.run should not be called when active probes are disabled")

    def _fake_report(*args, **kwargs):
        captured["findings"] = kwargs.get("findings") if "findings" in kwargs else (args[1] if len(args) > 1 else [])

    monkeypatch.setattr(subprocess, "run", _fake_run)
    monkeypatch.setattr(dispatcher, "discover_hidden_assets", lambda _url: [])
    monkeypatch.setattr(dispatcher, "check_security_headers", lambda _url: [])
    monkeypatch.setattr(dispatcher, "check_transport_security", lambda _url: [])
    monkeypatch.setattr(dispatcher, "check_api_posture", lambda _url: [])
    monkeypatch.setattr(dispatcher, "sync_and_generate_report", _fake_report)

    result = dispatcher.run_unauthenticated_pipeline("http://httpbin.org/get")
    assert result is None
    assert calls == []
    assert any(f.get("category") == "Perimeter Posture Verified" for f in captured.get("findings", []))


def test_unauthenticated_pipeline_invokes_nmap_and_nikto_when_enabled(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SAINT_ACTIVE_PROBES", "1")
    invoked_cmds = []

    def _fake_run(cmd, *args, **kwargs):
        invoked_cmds.append(list(cmd))
        return SimpleNamespace(stdout="", stderr="", returncode=0)

    monkeypatch.setattr(subprocess, "run", _fake_run)
    monkeypatch.setattr(dispatcher, "parse_nmap_output", lambda _out: [])
    monkeypatch.setattr(dispatcher, "parse_nikto_output", lambda _out: [])
    monkeypatch.setattr(dispatcher, "discover_hidden_assets", lambda _url: [])
    monkeypatch.setattr(dispatcher, "check_security_headers", lambda _url: [])
    monkeypatch.setattr(dispatcher, "check_transport_security", lambda _url: [])
    monkeypatch.setattr(dispatcher, "check_api_posture", lambda _url: [])
    monkeypatch.setattr(dispatcher, "sync_and_generate_report", lambda *args, **kwargs: None)

    target = "http://httpbin.org/get"
    result = dispatcher.run_unauthenticated_pipeline(target)
    assert result is None

    binaries = [cmd[0] for cmd in invoked_cmds]
    assert "nmap" in binaries
    assert "nikto" in binaries

    nmap_cmd = next(cmd for cmd in invoked_cmds if cmd[0] == "nmap")
    nikto_cmd = next(cmd for cmd in invoked_cmds if cmd[0] == "nikto")
    assert "httpbin.org" in nmap_cmd
    assert target in nikto_cmd


def test_credentialed_pipeline_skips_discovery_when_disabled(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SAINT_ACTIVE_PROBES", "0")
    called = {"discovery": False}
    captured = {}

    def _fake_discovery(_url):
        called["discovery"] = True
        return []

    def _fake_report(*args, **kwargs):
        captured["findings"] = kwargs.get("findings") if "findings" in kwargs else (args[1] if len(args) > 1 else [])

    monkeypatch.setattr(dispatcher, "discover_hidden_assets", _fake_discovery)
    monkeypatch.setattr(dispatcher, "check_security_headers", lambda _url: [])
    monkeypatch.setattr(dispatcher, "check_transport_security", lambda _url: [])
    monkeypatch.setattr(dispatcher, "check_api_posture", lambda _url: [])
    monkeypatch.setattr(dispatcher, "sync_and_generate_report", _fake_report)

    result = dispatcher.run_credentialed_pipeline("http://httpbin.org/get", "user", "secret")
    assert result is None
    assert called["discovery"] is False
    assert any("Cookie" in f.get("category", "") for f in captured.get("findings", []))


def test_credentialed_pipeline_invokes_discovery_when_enabled(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SAINT_ACTIVE_PROBES", "1")
    called = {"discovery": False}

    def _fake_discovery(_url):
        called["discovery"] = True
        return []

    monkeypatch.setattr(dispatcher, "discover_hidden_assets", _fake_discovery)
    monkeypatch.setattr(dispatcher, "check_security_headers", lambda _url: [])
    monkeypatch.setattr(dispatcher, "check_transport_security", lambda _url: [])
    monkeypatch.setattr(dispatcher, "check_api_posture", lambda _url: [])
    monkeypatch.setattr(dispatcher, "sync_and_generate_report", lambda *args, **kwargs: None)

    result = dispatcher.run_credentialed_pipeline("http://httpbin.org/get", "user", "secret")
    assert result is None
    assert called["discovery"] is True

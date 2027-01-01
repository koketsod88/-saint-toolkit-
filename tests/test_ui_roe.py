import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import ui


def test_extract_host_normalizes_urls_and_bare_hosts():
    assert ui._extract_host("https://WWW.DIS.ORG.BW/path?a=1") == "www.dis.org.bw"
    assert ui._extract_host("httpbin.org:8080/get") == "httpbin.org"
    assert ui._extract_host("") == ""


def test_prompt_roe_gate_blocks_out_of_scope_host():
    assert ui._prompt_roe_gate("https://evil.example.com", {"httpbin.org"}, active_probes=False) is False


def test_prompt_roe_gate_allows_in_scope_passive():
    assert ui._prompt_roe_gate("http://httpbin.org/get", {"httpbin.org"}, active_probes=False) is True


def test_prompt_roe_gate_requires_explicit_approval_for_active_probes(monkeypatch):
    monkeypatch.setattr("builtins.input", lambda _prompt: "yes")
    assert ui._prompt_roe_gate("http://httpbin.org/get", {"httpbin.org"}, active_probes=True) is False

    monkeypatch.setattr("builtins.input", lambda _prompt: "APPROVED")
    assert ui._prompt_roe_gate("http://httpbin.org/get", {"httpbin.org"}, active_probes=True) is True

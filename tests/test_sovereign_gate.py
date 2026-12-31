from pathlib import Path
import pytest

from core.graph.store import SovereignGraphStore
from core.proof.bundle import ProofBundleWriter
from core.reporting.gate import build_gated_report_payload, export_sarif
from policy.roe import RoEGuard, RoEManifest, ScopeViolationError


def test_roe_guard_enforces_host_and_approval():
    manifest = RoEManifest(
        engagement_id="ENG-2026-01",
        allowed_hosts=("www.letsgo.letshego.com",),
        allow_active_probes=False,
        require_approval_for_authz=True,
    )
    guard = RoEGuard(manifest)
    guard.check_url("https://www.letsgo.letshego.com/login?locale=en")

    with pytest.raises(ScopeViolationError):
        guard.check_url("https://evil.example/login")

    with pytest.raises(ScopeViolationError):
        guard.check_url("https://www.letsgo.letshego.com/api", active_probe=True)

    with pytest.raises(ScopeViolationError):
        guard.check_url("https://www.letsgo.letshego.com/graphql", action_id="authz-probe-1")

    guard.approve("authz-probe-1")
    guard.check_url("https://www.letsgo.letshego.com/graphql", action_id="authz-probe-1")


def test_proof_bundle_redacts_and_hashes(tmp_path: Path):
    writer = ProofBundleWriter(tmp_path)
    rec = writer.record_exchange(
        finding_id="SAINT-001",
        endpoint="https://www.letsgo.letshego.com/login?locale=en",
        method="GET",
        status_code=200,
        request_raw="GET /login HTTP/1.1\r\nAuthorization: Bearer secret_token_12345\r\n\r\n",
        response_raw="HTTP/1.1 200 OK\r\nServer: istio-envoy\r\n\r\n",
    )
    manifest_path = writer.write_manifest("ENG-2026-01")
    assert manifest_path.exists()
    blob = (tmp_path / rec.artifact_path).read_text(encoding="utf-8")
    assert "secret_token_12345" not in blob
    assert "[REDACTED]" in blob


def test_graph_store_deduplicates_nodes():
    store = SovereignGraphStore(":memory:")
    n1 = store.upsert_node("Endpoint", "https://example.test/graphql", {"status": 200})
    n2 = store.upsert_node("Endpoint", "https://example.test/graphql", {"status": 200})
    assert n1 == n2
    assert store.count_nodes("Endpoint") == 1
    store.close()


def test_gated_report_and_sarif(tmp_path: Path):
    raw = [
        {"title": "General Finding", "endpoint": "https://example.test/graphql", "status": "200", "severity": "Low"},
        {
            "title": "Correlated Al-Recon Exposure Chain",
            "endpoint": "https://example.test/login",
            "status": "Open",
            "severity": "Low",
            "evidence": "probe=header_probe $|http=200|$",
        },
    ]
    payload = build_gated_report_payload("https://example.test/login", raw)
    assert payload["counts"]["Low"] == 1
    assert len(payload["inventory"]) == 1
    assert "$|" not in payload["actionable"][0]["evidence"]
    assert "Al-Recon" not in payload["actionable"][0]["title"]

    sarif_path = export_sarif(payload, tmp_path / "saint.sarif.json")
    assert sarif_path.exists()
    assert "SAINT-Toolkit Sovereign" in sarif_path.read_text(encoding="utf-8")


def test_dispatcher_emits_sovereign_artifacts(tmp_path: Path, monkeypatch):
    import core.dispatcher as dispatcher

    monkeypatch.setenv("SAINT_ARTIFACT_DIR", str(tmp_path / "artifacts"))
    from contextlib import nullcontext
    import urllib.request

    class _FakeResp:
        status = 200
        headers = {"Server": "envoy"}
        def read(self, _n=-1):
            return b"<html>ok</html>"
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False

    monkeypatch.setattr(dispatcher, "sync_and_generate_report", lambda **kwargs: None)
    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout=8.0: _FakeResp())

    out = dispatcher._emit_sovereign_artifacts(
        "https://example.test/login?locale=en",
        [{"title": "General Finding", "endpoint": "https://example.test/graphql", "status": "200", "severity": "Low"}],
        mode="unauthenticated",
        out_root=str(tmp_path / "artifacts"),
    )
    import json

    assert out["proof_manifest"].exists()
    assert out["sarif"].exists()
    sarif_data = json.loads(out["sarif"].read_text(encoding="utf-8"))
    diff_props = sarif_data["runs"][0]["properties"]["saintDifferential"]
    assert diff_props["run_id"].endswith("-run")
    assert "regressed" in diff_props


def test_worker_runner_enforces_approval_and_records_proof(tmp_path: Path):
    from core.graph.scheduler import IntentScheduler, IntentTask
    from core.workers.base import WorkerContext
    from core.workers.contracts import ApiGraphqlWorker, AuthzDiffWorker, HeadersTlsWorker
    from core.workers.runner import SovereignWorkerRunner

    manifest = RoEManifest(
        engagement_id="ENG-WORKER-01",
        allowed_hosts=("fixture.local",),
        max_rps=100.0,
        allow_active_probes=True,
        require_approval_for_authz=True,
    )
    guard = RoEGuard(manifest)

    def fake_fetcher(url: str, method: str, headers: dict[str, str], timeout: float):
        if url.endswith("/graphql"):
            return 200, {"content-type": "application/json"}, '{"data":{"__schema":{"types":[]}}}'
        return 200, {"server": "envoy"}, "<html>ok</html>"

    ctx = WorkerContext(
        engagement_id=manifest.engagement_id,
        guard=guard,
        proof_writer=ProofBundleWriter(tmp_path / "proof"),
        timeout_s=2.0,
        fetcher=fake_fetcher,
    )
    runner = SovereignWorkerRunner(
        {
            "headers_tls": HeadersTlsWorker(),
            "api_graphql": ApiGraphqlWorker(),
            "authz_diff": AuthzDiffWorker(),
        },
        ctx,
    )

    sched = IntentScheduler()
    sched.enqueue(IntentTask("T-HDR", "headers_tls", "https://fixture.local/login"))
    sched.enqueue(IntentTask("T-GQL", "api_graphql", "https://fixture.local/graphql"))
    sched.enqueue(IntentTask("T-AUTHZ", "authz_diff", "https://fixture.local/api/profile", requires_approval=True))

    results = runner.drain(sched, allow_unapproved=False)
    assert len(results) == 2
    assert sched.summary()["pending"] == 1
    assert any(f["cwe"] == "CWE-693" for f in results[0].findings)
    assert any(f["cwe"] == "CWE-200" for f in results[1].findings)

    guard.approve("T-AUTHZ")
    results_approved = runner.drain(sched, allow_unapproved=True)
    assert len(results_approved) == 3
    authz_res = [r for r in results_approved if r.worker_name == "authz_diff"]
    assert len(authz_res) == 1 and authz_res[0].ok is True
    assert any(f["cwe"] == "CWE-862" for f in authz_res[0].findings)

    manifest_path = runner.finalize_manifest()
    assert manifest_path.exists()


def test_differential_graph_tracks_remediation_and_regression(tmp_path: Path):
    from datetime import datetime, timedelta, timezone
    from core.graph.diff import DifferentialGraphStore

    t0 = datetime(2026, 12, 31, 0, 0, tzinfo=timezone.utc)
    store = DifferentialGraphStore(tmp_path / "diff.sqlite")
    try:
        finding = {"cwe": "CWE-693", "title": "Missing HSTS", "endpoint": "https://app.test", "severity": "Low"}

        d1 = store.record_run("run-1", "https://app.test", [finding], now=t0)
        assert len(d1.new) == 1 and d1.mean_mttr_hours is None

        d2 = store.record_run("run-2", "https://app.test", [], now=t0 + timedelta(hours=6))
        assert len(d2.remediated) == 1 and d2.mean_mttr_hours == 6.0

        d3 = store.record_run("run-3", "https://app.test", [finding], now=t0 + timedelta(hours=12))
        assert len(d3.regressed) == 1 and d3.mean_mttr_hours is None
    finally:
        store.close()

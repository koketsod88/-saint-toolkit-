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
    monkeypatch.setattr(dispatcher, "sync_and_generate_report", lambda **kwargs: None)

    out = dispatcher._emit_sovereign_artifacts(
        "https://example.test/login?locale=en",
        [{"title": "General Finding", "endpoint": "https://example.test/graphql", "status": "200", "severity": "Low"}],
        mode="unauthenticated",
        out_root=str(tmp_path / "artifacts"),
    )
    assert out["proof_manifest"].exists()
    assert out["sarif"].exists()

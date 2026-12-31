from __future__ import annotations

import json
import tempfile
from pathlib import Path

import sys
from pathlib import Path as _Path
_ROOT = str(_Path(__file__).resolve().parent.parent)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)


from core.graph.store import SovereignGraphStore
from core.proof.bundle import ProofBundleWriter
from core.reporting.gate import build_gated_report_payload, export_sarif


def run_fixture_eval(out_dir: Path | None = None) -> dict:
    ctx = tempfile.TemporaryDirectory(prefix="saint-eval-") if out_dir is None else None
    base = Path(out_dir) if out_dir is not None else Path(ctx.name)

    try:
        store = SovereignGraphStore(base / "graph.sqlite")
        root = store.upsert_node("Host", "fixture.local")
        gql = store.upsert_node("Endpoint", "https://fixture.local/graphql", {"status": 200})
        store.link(root, "EXPOSES", gql)

        writer = ProofBundleWriter(base / "proof")
        writer.record_exchange(
            finding_id="SAINT-HDR-01",
            endpoint="https://fixture.local/login",
            method="GET",
            status_code=200,
            request_raw="GET /login HTTP/1.1\r\nAuthorization: Bearer tok_test_99999\r\n\r\n",
            response_raw="HTTP/1.1 200 OK\r\nServer: envoy\r\n\r\n",
        )
        manifest_path = writer.write_manifest("EVAL-001")

        raw_findings = [
            {"title": "General Finding", "endpoint": "https://fixture.local/graphql", "status": "200", "severity": "Low"},
            {
                "title": "Missing HTTP Security Headers",
                "endpoint": "https://fixture.local/login",
                "status": "Open",
                "severity": "Low",
                "evidence": "probe=header_probe $|http=200|$",
            },
        ]
        payload = build_gated_report_payload("https://fixture.local/login", raw_findings)
        sarif_path = export_sarif(payload, base / "report.sarif.json")

        assert payload["counts"]["Low"] == 1
        assert len(payload["inventory"]) == 1
        assert manifest_path.exists() and sarif_path.exists()

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        summary = {
            "passed": True,
            "graph_endpoints": store.count_nodes("Endpoint"),
            "actionable_low": payload["counts"]["Low"],
            "inventory_count": len(payload["inventory"]),
            "bundle_sha256": manifest["bundle_sha256"][:16],
        }
        store.close()
        return summary
    finally:
        if ctx is not None:
            ctx.cleanup()


if __name__ == "__main__":
    print(json.dumps(run_fixture_eval(), indent=2))

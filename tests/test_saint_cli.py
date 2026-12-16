import json
import sys
import saint_cli
import saint_vapt_core as core


def test_cli_generates_artifacts_and_compares_scans(monkeypatch, tmp_path):
    first_findings = [
        core.Finding(
            finding_id="SAINT-001",
            title="Missing HSTS Header",
            target="https://example.test",
            endpoint="/",
            severity="Low",
            cwe="CWE-319",
            evidence="No HSTS header",
            impact="Downgrade exposure",
            remediation="Add HSTS",
            verification_cmd="curl -sI https://example.test/",
        )
    ]
    second_findings = [
        core.Finding(
            finding_id="SAINT-001",
            title="Missing CSP Header",
            target="https://example.test",
            endpoint="/login",
            severity="Medium",
            cwe="CWE-693",
            evidence="No CSP header",
            impact="XSS risk",
            remediation="Add CSP",
            verification_cmd="curl -sI https://example.test/login",
        )
    ]

    runs = iter([first_findings, second_findings])
    monkeypatch.setattr(saint_cli, "run_http_security_checks", lambda *a, **kw: next(runs))
    monkeypatch.setattr(saint_cli, "export_executive_pdf", lambda *a, **kw: False)

    out_dir = tmp_path / "scans"
    monkeypatch.setattr(
        sys,
        "argv",
        ["saint_cli.py", "--target", "https://example.test", "--out-dir", str(out_dir)],
    )
    assert saint_cli.main() == 0

    json_files = sorted(out_dir.glob("*.json"))
    md_files = sorted(out_dir.glob("*.md"))
    assert len(json_files) == 1
    assert len(md_files) == 1
    assert json.loads(json_files[0].read_text(encoding="utf-8"))[0]["title"] == "Missing HSTS Header"

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "saint_cli.py",
            "--target",
            "https://example.test",
            "--out-dir",
            str(out_dir),
            "--compare",
            str(json_files[0]),
        ],
    )
    assert saint_cli.main() == 0

    latest_md = sorted(out_dir.glob("*.md"))[-1].read_text(encoding="utf-8")
    assert "Scan-over-Scan Delta" in latest_md
    assert "Newly Identified: 1" in latest_md or "New: 1" in latest_md
    assert "Remediated Since Last Run: 1" in latest_md or "Remediated: 1" in latest_md

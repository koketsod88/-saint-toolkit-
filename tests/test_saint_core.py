from saint_vapt_core import (
    Finding,
    build_executive_pdf_html,
    build_markdown_report,
    calculate_risk_score,
    diff_scans,
)


def _make_finding(
    fid="SAINT-001",
    title="Missing CSP Header",
    endpoint="/",
    severity="Medium",
    cwe="CWE-693",
    status="Open",
):
    return Finding(
        finding_id=fid,
        title=title,
        target="https://example.test",
        endpoint=endpoint,
        severity=severity,
        cwe=cwe,
        status=status,
        evidence="Test evidence",
        impact="Test impact",
        remediation="Test remediation",
        verification_cmd="curl -sI https://example.test/",
    )


def test_risk_score_ignores_informational_and_respects_multiplier():
    findings = [
        _make_finding(severity="Informational", status="Open"),
        _make_finding(severity="Medium", status="Open"),
    ]
    uat_score, uat_rating = calculate_risk_score(findings, env_multiplier=0.75)
    prod_score, prod_rating = calculate_risk_score(findings, env_multiplier=1.0)

    assert uat_score == 1.1
    assert uat_rating == "LOW"
    assert prod_score == 1.5
    assert prod_rating == "LOW"


def test_diff_scans_detects_new_persistent_and_remediated():
    prev = [
        _make_finding(fid="SAINT-001", title="Missing HSTS Header", endpoint="/", severity="Low", cwe="CWE-319"),
        _make_finding(fid="SAINT-002", title="Missing CSP Header", endpoint="/login", severity="Medium", cwe="CWE-693"),
    ]
    curr = [
        _make_finding(fid="SAINT-001", title="Missing CSP Header", endpoint="/login", severity="Medium", cwe="CWE-693"),
        _make_finding(fid="SAINT-002", title="Cookie Missing HttpOnly Flag", endpoint="/login", severity="Low", cwe="CWE-1004"),
    ]
    delta = diff_scans(prev, curr)

    assert len(delta["new"]) == 1
    assert delta["new"][0].title == "Cookie Missing HttpOnly Flag"
    assert len(delta["persistent"]) == 1
    assert delta["persistent"][0].title == "Missing CSP Header"
    assert len(delta["remediated"]) == 1
    assert delta["remediated"][0].title == "Missing HSTS Header"


def test_markdown_and_executive_pdf_html_include_delta_and_findings():
    prev = [_make_finding(title="Old Finding", endpoint="/old")]
    curr = [_make_finding(title="Reflected Arbitrary CORS Origin", endpoint="/api", severity="Medium", cwe="CWE-942")]

    md = build_markdown_report("https://example.test", curr, prev_findings=prev, env_multiplier=1.0)
    html = build_executive_pdf_html("https://example.test", curr, prev_findings=prev, env_multiplier=1.0)

    assert "Scan-over-Scan Delta" in md
    assert "Reflected Arbitrary CORS Origin" in md
    assert "SAINT-Toolkit Executive VAPT Report" in html
    assert "Reflected Arbitrary CORS Origin" in html

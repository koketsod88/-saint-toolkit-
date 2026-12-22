from core.reporting_hygiene import compute_risk_summary, escape_xml, normalize_findings


def test_locale_query_survives_xml_escaping():
    url = "https://app.uat.letshego.com/login?redirect=/home&locale=en"
    escaped = escape_xml(url)
    assert "locale;=en" not in escaped
    assert "locale=en" in escaped


def test_false_positive_cookie_and_200_inventory_are_normalized():
    raw = [
        {
            "severity": "Medium",
            "category": "Authenticated Session Cookie Without Secure Flag",
            "cve": "CVE-2023-38408",
            "endpoint": "https://app.uat.letshego.com/api/v1/auth/login",
            "status": "Active",
            "observed_set_cookie": False,
        },
        {
            "severity": "Medium",
            "category": "General Finding",
            "cve": "CVE-2023-38408",
            "endpoint": "https://app.uat.letshego.com/login?redirect=/home&locale=en",
            "status": "200",
        },
        {
            "severity": "Medium",
            "category": "General Finding",
            "cve": "CVE-2023-38408",
            "endpoint": "https://app.uat.letshego.com/login?redirect=/home&locale=en",
            "status": "200",
        },
    ]

    norm = normalize_findings(raw, "https://app.uat.letshego.com/login?redirect=/home&locale=en")
    assert len(norm) == 2
    assert all(f["severity"] == "Info" for f in norm)
    assert all(f.get("cve") is None for f in norm)

    summary = compute_risk_summary(norm)
    assert summary["counts"]["Medium"] == 0
    assert summary["score"] == 0.0
    assert summary["rating"] == "INFO"


def test_letsgo_report_mix_separates_inventory_and_cleans_evidence():
    from core.correlator import should_emit_ai_recon_chain
    from core.reporting_hygiene import (
        clean_evidence_string,
        header_specific_impact,
        partition_findings_for_report,
    )

    raw_findings = [
        {
            "title": "General Finding",
            "endpoint": "https://www.letsgo.letshego.com/graphql",
            "status": "200",
            "severity": "Low",
        },
        {
            "title": "General Finding",
            "endpoint": "https://www.letsgo.letshego.com/api/v1/docs",
            "status": "200",
            "severity": "Info",
        },
        {
            "title": "Missing HTTP Security Headers",
            "endpoint": "https://www.letsgo.letshego.com/?locale=en",
            "status": "Confirmed",
            "severity": "Low",
            "evidence": "probe=header_probe $|http=200|$",
        },
    ]

    actionable, inventory = partition_findings_for_report(raw_findings)
    assert len(inventory) == 2
    assert len(actionable) == 1
    assert actionable[0]["endpoint"].endswith("?locale=en")
    assert clean_evidence_string(actionable[0]["evidence"]) == "probe=header_probe http=200"
    assert "Referrer" in header_specific_impact("Referrer-Policy")
    assert "clickjacking" not in header_specific_impact("Referrer-Policy").lower()
    assert should_emit_ai_recon_chain(actionable) is True
    assert should_emit_ai_recon_chain(inventory) is False

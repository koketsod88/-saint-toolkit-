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

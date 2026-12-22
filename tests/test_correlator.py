from core.correlator import correlate_and_score


def test_info_only_and_dns_telemetry_stays_zero():
    findings = [
        {"severity": "Info", "category": "DNS Resolution Telemetry", "status": "Unresolved"},
        {"severity": "Info", "category": "Authenticated Session Cookie Without Secure Flag", "status": "Not Observed"},
    ]
    res = correlate_and_score(findings, "https://example.test")
    assert res["risk_score"] == 0.0
    assert res["rating"] == "INFO"
    assert res["chains"] == []


def test_transport_and_hsts_chain_elevates_score():
    findings = [
        {
            "severity": "Medium",
            "category": "HTTPS Unavailable / TLS Handshake Failure",
            "status": "Confirmed",
            "impact": "Missing Strict-Transport-Security (HSTS) on HTTPS.",
        },
        {
            "severity": "Info",
            "category": "Tech-Stack Fingerprinting Header (x-powered-by)",
            "status": "Exposed (Express)",
            "impact": "Exposes framework metadata.",
        },
    ]
    res = correlate_and_score(findings, "https://example.test")
    assert len(res["chains"]) == 2
    assert res["risk_score"] > 1.5

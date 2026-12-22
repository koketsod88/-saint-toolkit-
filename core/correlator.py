from __future__ import annotations

from typing import Any


SEVERITY_WEIGHTS = {
    "Critical": 4.0,
    "High": 3.0,
    "Medium": 1.5,
    "Low": 0.5,
    "Info": 0.0,
}


def correlate_and_score(findings: list[dict[str, Any]], target_url: str) -> dict[str, Any]:
    """Chain related findings into attack-path correlations and compute a gated risk score."""
    items = [dict(f) for f in (findings or [])]
    active = [f for f in items if (f.get("status") or "").strip().lower() != "not observed"]

    categories_blob = " ".join((f.get("category") or "").lower() for f in active)
    statuses_blob = " ".join((f.get("status") or "").lower() for f in active)

    chains: list[dict[str, Any]] = []

    has_cleartext_or_tls_issue = (
        "cleartext http" in categories_blob
        or "tls handshake failure" in categories_blob
        or "https unavailable" in categories_blob
    )
    has_missing_hsts = "strict-transport-security" in " ".join((f.get("impact") or "").lower() for f in active)
    has_fingerprint = "tech-stack fingerprinting header" in categories_blob or "x-powered-by" in statuses_blob

    if has_cleartext_or_tls_issue and has_missing_hsts:
        chains.append({
            "severity": "Medium",
            "category": "Correlated Transport Downgrade Chain",
            "endpoint": target_url,
            "status": "Correlated",
            "cve": "N/A",
            "cwe": "CWE-319",
            "impact": "Transport/TLS weakness combined with missing HSTS increases downgrade and interception risk during AI-assisted traffic probing.",
            "remediation": "Enforce HTTPS-only redirects at the edge, repair TLS termination, and set Strict-Transport-Security with a long max-age.",
        })

    if has_fingerprint and any((f.get("severity") in ("Low", "Medium", "High", "Critical")) for f in active):
        chains.append({
            "severity": "Low",
            "category": "Correlated AI-Recon Exposure Chain",
            "endpoint": target_url,
            "status": "Correlated",
            "cve": "N/A",
            "cwe": "CWE-200",
            "impact": "Exposed framework/proxy banners paired with hardening gaps lower the effort required for automated exploit-chain selection.",
            "remediation": "Strip Server/X-Powered-By banners at the reverse proxy and close remaining baseline hardening gaps.",
        })

    # Bucket-weighted score: verified non-info items drive the score; Info/DNS telemetry never inflates it.
    verified_weighted = sum(
        SEVERITY_WEIGHTS.get(f.get("severity", "Info"), 0.0)
        for f in active
        if (f.get("category") or "").lower().find("tech-stack fingerprinting header") == -1
        and (f.get("category") or "").lower().find("missing http security headers") == -1
    )
    chain_weighted = sum(SEVERITY_WEIGHTS.get(c.get("severity", "Info"), 0.0) * 0.25 for c in chains)

    raw_score = verified_weighted + chain_weighted
    risk_score = round(min(10.0, raw_score), 1)

    if risk_score >= 8.0:
        rating = "CRITICAL"
    elif risk_score >= 6.0:
        rating = "HIGH"
    elif risk_score >= 3.0:
        rating = "MEDIUM"
    elif risk_score > 0.0:
        rating = "LOW"
    else:
        rating = "INFO"

    return {
        "risk_score": risk_score,
        "rating": rating,
        "chains": chains,
        "correlated_findings": active + chains,
    }


def should_emit_ai_recon_chain(findings: list[dict]) -> bool:
    """Only emit a correlated exposure chain when >=1 non-Info actionable finding exists."""
    return any(
        str(f.get("finding_kind", "")).strip().lower() != "inventory"
        and str(f.get("severity", "Info")).strip().lower() not in {"info", "informational", "none", ""}
        for f in findings
    )

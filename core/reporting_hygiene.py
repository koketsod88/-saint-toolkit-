from __future__ import annotations

from html import escape as _html_escape
from typing import Any
from urllib.parse import urlsplit, urlunsplit
from xml.sax.saxutils import escape as _xml_escape

REMEDIATION_PLAYBOOKS: dict[str, tuple[str, str]] = {
    "cookie_security": (
        "Session cookie attribute verification (Secure, HttpOnly, SameSite).",
        "Set Secure, HttpOnly, and SameSite=Lax/Strict on all session/auth cookies; only flag missing Secure when a Set-Cookie header is observed.",
    ),
    "hsts": (
        "HTTP Strict Transport Security policy check.",
        "Enforce Strict-Transport-Security with max-age>=15552000, includeSubDomains, and preload on HTTPS origins.",
    ),
    "inventory": (
        "Passive/active endpoint discovery record (non-vulnerability telemetry).",
        "No remediation required for expected reachable endpoints; confirm authz controls and remove stale/debug routes.",
    ),
    "general": (
        "No exploitable vulnerabilities or misconfigurations identified within the scoped perimeter scan.",
        "No remediation required. Maintain baseline monitoring and re-scan after major releases.",
    ),
}


def normalize_url(url: str, fallback: str = "") -> str:
    raw = (url or fallback or "").strip()
    if not raw:
        return ""
    parts = urlsplit(raw)
    if not (parts.scheme and parts.netloc):
        return raw
    return urlunsplit((
        parts.scheme.lower(),
        parts.netloc.lower(),
        parts.path or "/",
        parts.query,
        "",
    ))


def _infer_check_type(category: str, status: str) -> str:
    c = category.lower()
    if "cookie" in c:
        return "cookie_security"
    if "hsts" in c or "strict-transport" in c:
        return "hsts"
    if status in {"200", "204", "301", "302", "401", "403", "405"} and c in {"general finding", "endpoint discovery", "inventory"}:
        return "inventory"
    return "general"


def normalize_findings(findings: list[dict[str, Any]] | None, target_url: str) -> list[dict[str, Any]]:
    normalized_target = normalize_url(target_url)
    deduped: dict[tuple[str, str, str, str], dict[str, Any]] = {}

    for raw in findings or []:
        if not isinstance(raw, dict):
            continue
        item = dict(raw)
        category = str(item.get("category") or item.get("title") or "General Finding").strip()
        endpoint = normalize_url(str(item.get("endpoint") or item.get("url") or ""), fallback=normalized_target)
        status = str(item.get("status") or "Active").strip()
        severity = str(item.get("severity") or "Info").strip().title()
        check_type = _infer_check_type(category, status)

        # Gate scanner errors and open-port telemetry
        endpoint_low = endpoint.lower()
        cat_low = category.lower()
        status_low = status.lower()
        if "[fail]" in endpoint_low or "unable to connect" in endpoint_low or "connection refused" in endpoint_low or "timed out" in endpoint_low:
            severity = "Info"
            check_type = "inventory"
            if status_low in {"confirmed", "active", ""}:
                status = "Scan Error"
            item["cve"] = None
            item["cwe"] = "N/A"
        elif "open port" in cat_low or "service detected" in cat_low:
            severity = "Info"
            check_type = "inventory"
            item["cve"] = None
            item["cwe"] = "N/A"

        # Gate cookie findings on observed Set-Cookie evidence
        if check_type == "cookie_security" and not item.get("observed_set_cookie"):
            severity = "Info"
            status = "Not Observed" if status in {"Active", "", "Unknown"} else status
            item["cve"] = None
            item.setdefault("cwe", "CWE-614")
        elif check_type == "inventory":
            severity = "Info"
            item["cve"] = None
            item.setdefault("cwe", "N/A")

        # Strip unrelated CVE fallbacks on non-SSH/unverified checks
        raw_cve = item.get("cve")
        if not raw_cve or (str(raw_cve).upper() == "CVE-2023-38408" and check_type != "ssh"):
            item["cve"] = None
            if not item.get("cwe"):
                item["cwe"] = "CWE-614" if check_type == "cookie_security" else "N/A"

        evidence_type = str(item.get("evidence_type") or ("header" if check_type in {"cookie_security", "hsts"} else "inventory"))
        impact, remediation = REMEDIATION_PLAYBOOKS.get(check_type, REMEDIATION_PLAYBOOKS["general"])

        item.update({
            "category": category,
            "endpoint": endpoint,
            "status": status,
            "severity": severity,
            "check_type": check_type,
            "evidence_type": evidence_type,
            "impact": str(item.get("impact") or impact),
            "remediation": str(item.get("remediation") or remediation),
        })

        key = (check_type, category.lower(), endpoint.lower(), status.lower())
        existing = deduped.get(key)
        if existing is None:
            deduped[key] = item
        else:
            # Keep higher observed_set_cookie proof if any duplicate had it
            if item.get("observed_set_cookie") and not existing.get("observed_set_cookie"):
                deduped[key] = item

    return list(deduped.values())


def compute_risk_summary(findings: list[dict[str, Any]]) -> dict[str, Any]:
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in findings:
        sev = str(f.get("severity") or "Info").strip().title()
        if sev == "Informational":
            sev = "Info"
        counts[sev if sev in counts else "Info"] += 1

    score = min(
        10.0,
        round(
            counts["Critical"] * 4.0
            + counts["High"] * 3.5
            + counts["Medium"] * 1.5
            + counts["Low"] * 0.5,
            1,
        ),
    )

    if counts["Critical"] > 0 or score >= 9.0:
        rating = "CRITICAL"
    elif counts["High"] > 0 or score >= 7.0:
        rating = "HIGH"
    elif counts["Medium"] > 0 or score >= 4.0:
        rating = "MEDIUM"
    elif counts["Low"] > 0 or score > 0:
        rating = "LOW"
    else:
        rating = "INFO"

    return {"score": score, "rating": rating, "counts": counts}


def escape_xml(value: Any) -> str:
    return _xml_escape(str(value if value is not None else ""))


def escape_html(value: Any) -> str:
    return _html_escape(str(value if value is not None else ""), quote=True)


# --- Added by reporting hygiene patch ---
import re as _re

_HEADER_IMPACTS = {
    "referrer-policy": (
        "Missing Referrer-Policy can leak URL paths, query parameters, or origin context "
        "to third-party origins."
    ),
    "x-frame-options": "Missing X-Frame-Options or CSP frame-ancestors increases clickjacking risk.",
    "x-content-type-options": "Missing X-Content-Type-Options increases MIME-sniffing risk.",
    "strict-transport-security": "Missing HSTS increases protocol-downgrade risk on initial requests.",
}


def clean_evidence_string(evidence: str) -> str:
    """Normalize legacy '$|...|' markers and whitespace in evidence strings."""
    if not evidence:
        return ""
    s = _re.sub(r"\$\|+", " ", str(evidence))
    s = _re.sub(r"\|+\$", " ", s)
    s = _re.sub(r"\s*\|\s*", " | ", s)
    return _re.sub(r"\s{2,}", " ", s).strip(" |")


def header_specific_impact(header_name: str, fallback: str = "") -> str:
    key = (header_name or "").strip().lower()
    return _HEADER_IMPACTS.get(key, fallback or "Missing defense-in-depth HTTP response header.")


def is_inventory_only_finding(finding: dict) -> bool:
    """Return True for passive/active 200/discovery records that are not vulnerabilities."""
    title = (finding.get("title") or finding.get("name") or "").strip().lower()
    status = str(finding.get("status") or "").strip().lower()
    sev = str(finding.get("severity") or "").strip().lower()
    kind = str(finding.get("finding_kind") or "").strip().lower()
    if kind == "inventory":
        return True
    if title == "general finding" and (status in {"200", "active", ""} or sev == "info"):
        return True
    return False


def partition_findings_for_report(findings: list) -> tuple[list, list]:
    """Split findings (dicts or Finding dataclasses) into (actionable, inventory)."""
    from dataclasses import is_dataclass

    actionable, inventory = [], []
    for f in findings:
        is_obj = not isinstance(f, dict)
        if isinstance(f, dict):
            view = dict(f)
        elif is_dataclass(f):
            view = {k: getattr(f, k) for k in f.__dataclass_fields__}
        else:
            view = dict(vars(f))

        if isinstance(view.get("evidence"), str):
            cleaned = clean_evidence_string(view["evidence"])
            view["evidence"] = cleaned
            if is_obj:
                try:
                    f.evidence = cleaned
                except Exception:
                    pass

        if is_inventory_only_finding(view):
            if is_obj:
                try:
                    f.severity = "Info"
                except Exception:
                    pass
                inventory.append(f)
            else:
                view["severity"] = "Info"
                view["finding_kind"] = "inventory"
                inventory.append(view)
        else:
            actionable.append(f if is_obj else view)
    return actionable, inventory

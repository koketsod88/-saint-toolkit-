from __future__ import annotations

import json
import re
from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.reporting_hygiene import clean_evidence_string, partition_findings_for_report


def sanitize_text(value: Any) -> str:
    txt = "" if value is None else str(value)
    txt = txt.replace("Al-Recon", "AI-Recon").replace("Al-assisted", "AI-assisted")
    txt = re.sub(r"\$\|+|\|+\$", " ", txt)
    txt = re.sub(r"\s*\|\s*", " | ", txt)
    return re.sub(r"\s{2,}", " ", txt).strip()


def to_finding_dict(item: Any) -> dict[str, Any]:
    if isinstance(item, dict):
        d = dict(item)
    elif is_dataclass(item):
        d = asdict(item)
    else:
        d = dict(vars(item))

    d["title"] = sanitize_text(d.get("title") or d.get("category") or "Finding")
    d["endpoint"] = sanitize_text(d.get("endpoint") or d.get("target") or "")
    d["severity"] = sanitize_text(d.get("severity") or "Info")
    d["status"] = sanitize_text(d.get("status") or "Open")
    d["impact"] = sanitize_text(d.get("impact") or "")
    d["remediation"] = sanitize_text(d.get("remediation") or "")
    if isinstance(d.get("evidence"), str):
        d["evidence"] = sanitize_text(clean_evidence_string(d["evidence"]))
    return d


def build_gated_report_payload(target: str, raw_findings: list[Any]) -> dict[str, Any]:
    normalized = [to_finding_dict(f) for f in (raw_findings or [])]
    actionable, inventory = partition_findings_for_report(normalized)

    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for row in actionable:
        sev = row.get("severity", "Info")
        if sev not in counts:
            sev = "Info"
        counts[sev] += 1

    return {
        "target": sanitize_text(target),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "counts": counts,
        "actionable": actionable,
        "inventory": inventory,
    }


def export_sarif(payload: dict[str, Any], out_path: Path) -> Path:
    sarif_sev = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note", "Info": "note"}
    results = []
    for idx, f in enumerate(payload.get("actionable", []), 1):
        results.append(
            {
                "ruleId": f.get("cwe") or f"SAINT-{idx:03d}",
                "level": sarif_sev.get(f.get("severity", "Info"), "note"),
                "message": {"text": f"{f.get('title')} — {f.get('impact') or f.get('status')}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.get("endpoint") or payload.get("target", "")}
                        }
                    }
                ],
            }
        )

    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SAINT-Toolkit Sovereign",
                        "informationUri": "https://github.com/koketsod88/-saint-toolkit-",
                        "rules": [],
                    }
                },
                "results": results,
            }
        ],
    }
    out_path = Path(out_path)
    out_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    return out_path

from __future__ import annotations

import json
import os
import re
import urllib.request
from typing import Any


_SECRET_PATTERNS = [
    re.compile(r"(?i)(authorization\s*:\s*bearer\s+)\S+"),
    re.compile(r"(?i)(bearer\s+)\S+"),
    re.compile(r"(?i)(authorization|cookie|set-cookie|x-api-key|token)\s*[:=]\s*[^\s,;]+"),
    re.compile(r"(?i)(password|passwd|secret)\s*[:=]\s*[^\s,;]+"),
]


def redact_text(text: str) -> str:
    redacted = text
    for pat in _SECRET_PATTERNS:
        if "bearer" in pat.pattern.lower():
            redacted = pat.sub(r"\1[REDACTED]", redacted)
        else:
            redacted = pat.sub(r"\1=[REDACTED]", redacted)
    return redacted


def build_redacted_payload(
    target_url: str,
    risk_score: float,
    rating: str,
    findings: list[dict[str, Any]],
    chains: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    redact_enabled = os.getenv("REDACT_SECRETS", "true").strip().lower() in ("1", "true", "yes", "on")

    def _clean(val: Any) -> Any:
        if not redact_enabled or not isinstance(val, str):
            return val
        return redact_text(val)

    compact_findings = [
        {
            "severity": f.get("severity", "Info"),
            "category": _clean(f.get("category", "")),
            "endpoint": _clean(f.get("endpoint", target_url)),
            "status": _clean(f.get("status", "")),
            "cwe": f.get("cwe", "N/A"),
            "probe": (f.get("evidence") or {}).get("probe", "unknown"),
        }
        for f in (findings or [])
        if (f.get("status") or "").strip().lower() != "not observed"
    ]

    return {
        "target": _clean(target_url),
        "risk_score": risk_score,
        "rating": rating,
        "chains_count": len(chains or []),
        "findings": compact_findings[:25],
    }


def generate_ai_brief(
    target_url: str,
    risk_score: float,
    rating: str,
    findings: list[dict[str, Any]],
    chains: list[dict[str, Any]] | None = None,
    model: str = "qwen3:4b",
    ollama_url: str = "http://127.0.0.1:11434/api/generate",
    timeout: int = 20,
) -> str | None:
    """Generate a concise executive brief from redacted, bucketed telemetry via local Ollama."""
    payload_obj = build_redacted_payload(target_url, risk_score, rating, findings, chains)
    prompt = (
        "You are a SOC/VAPT executive briefing assistant. Summarize ONLY the provided JSON "
        "in 3 short bullets: (1) Posture & Risk, (2) Priority Fixes, (3) Verification Note. "
        "Do not invent CVEs or exploit claims.\n"
        f"{json.dumps(payload_obj, indent=2)}"
    )

    body = json.dumps({
        "model": model,
        "prompt": prompt,
        "stream": False,
        "options": {"temperature": 0.2},
    }).encode("utf-8")

    req = urllib.request.Request(
        ollama_url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        text = (data.get("response") or "").strip()
        return redact_text(text) if text else None
    except Exception:
        return None

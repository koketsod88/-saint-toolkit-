from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def make_evidence(
    probe: str,
    target: str,
    status_code: int | None = None,
    detail: str | None = None,
) -> dict[str, Any]:
    ev: dict[str, Any] = {
        "probe": probe,
        "target": target,
        "observed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    if status_code is not None:
        ev["status_code"] = status_code
    if detail:
        ev["detail"] = detail[:200]
    return ev


def attach_evidence(findings: list[dict[str, Any]], probe: str, target: str, status_code: int | None = None, detail: str | None = None) -> list[dict[str, Any]]:
    ev = make_evidence(probe, target, status_code=status_code, detail=detail)
    for f in findings:
        f.setdefault("evidence", ev)
    return findings

from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def finding_fingerprint(finding: dict[str, Any]) -> str:
    payload = "|".join(
        [
            str(finding.get("cwe", "")).strip().upper(),
            str(finding.get("title", "")).strip().lower(),
            str(finding.get("endpoint", "")).strip().lower(),
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


@dataclass
class DiffSummary:
    run_id: str
    new: list[str]
    persistent: list[str]
    remediated: list[str]
    regressed: list[str]
    mean_mttr_hours: float | None


class DifferentialGraphStore:
    """SQLite-backed run history for regression detection and MTTR tracking."""

    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path))
        self._init_schema()

    def _init_schema(self) -> None:
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS finding_history (
                fingerprint TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                endpoint TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                remediated_at TEXT,
                occurrences INTEGER NOT NULL DEFAULT 1,
                last_json TEXT NOT NULL
            )
            """
        )
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_runs (
                run_id TEXT PRIMARY KEY,
                target TEXT NOT NULL,
                recorded_at TEXT NOT NULL,
                fingerprints_json TEXT NOT NULL
            )
            """
        )
        self.conn.commit()

    def record_run(self, run_id: str, target: str, findings: list[dict[str, Any]], *, now: datetime | None = None) -> DiffSummary:
        ts = (now or datetime.now(timezone.utc)).isoformat()
        current_fps = {finding_fingerprint(f): f for f in findings}

        rows = self.conn.execute(
            "SELECT fingerprint, first_seen, remediated_at, occurrences FROM finding_history"
        ).fetchall()
        existing = {r[0]: {"first_seen": r[1], "remediated_at": r[2], "occurrences": r[3]} for r in rows}

        new_fps: list[str] = []
        persistent_fps: list[str] = []
        regressed_fps: list[str] = []
        remediated_fps: list[str] = []
        mttr_samples: list[float] = []

        for fp, finding in current_fps.items():
            title = str(finding.get("title", "Finding"))
            severity = str(finding.get("severity", "Info"))
            endpoint = str(finding.get("endpoint", target))
            if fp not in existing:
                new_fps.append(fp)
                self.conn.execute(
                    """
                    INSERT INTO finding_history
                    (fingerprint, title, severity, endpoint, first_seen, last_seen, remediated_at, occurrences, last_json)
                    VALUES (?, ?, ?, ?, ?, ?, NULL, 1, ?)
                    """,
                    (fp, title, severity, endpoint, ts, ts, json.dumps(finding, sort_keys=True)),
                )
            else:
                prev = existing[fp]
                if prev["remediated_at"] is not None:
                    regressed_fps.append(fp)
                else:
                    persistent_fps.append(fp)
                self.conn.execute(
                    """
                    UPDATE finding_history
                    SET title=?, severity=?, endpoint=?, last_seen=?, remediated_at=NULL, occurrences=?, last_json=?
                    WHERE fingerprint=?
                    """,
                    (title, severity, endpoint, ts, prev["occurrences"] + 1, json.dumps(finding, sort_keys=True), fp),
                )

        for fp, prev in existing.items():
            if fp not in current_fps and prev["remediated_at"] is None:
                remediated_fps.append(fp)
                self.conn.execute(
                    "UPDATE finding_history SET remediated_at=? WHERE fingerprint=?",
                    (ts, fp),
                )
                try:
                    t0 = datetime.fromisoformat(prev["first_seen"])
                    t1 = datetime.fromisoformat(ts)
                    mttr_samples.append(max(0.0, (t1 - t0).total_seconds() / 3600.0))
                except ValueError:
                    pass

        self.conn.execute(
            "INSERT OR REPLACE INTO scan_runs (run_id, target, recorded_at, fingerprints_json) VALUES (?, ?, ?, ?)",
            (run_id, target, ts, json.dumps(sorted(current_fps.keys()))),
        )
        self.conn.commit()

        mean_mttr = round(sum(mttr_samples) / len(mttr_samples), 2) if mttr_samples else None
        return DiffSummary(
            run_id=run_id,
            new=sorted(new_fps),
            persistent=sorted(persistent_fps),
            remediated=sorted(remediated_fps),
            regressed=sorted(regressed_fps),
            mean_mttr_hours=mean_mttr,
        )

    def close(self) -> None:
        self.conn.close()

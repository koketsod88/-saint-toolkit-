from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

_SECRET_PATTERNS = [
    re.compile(r"(?i)(authorization\s*:\s*bearer\s+)[A-Za-z0-9._\-]+"),
    re.compile(r"(?i)(cookie\s*:\s*)[^\r\n]+"),
    re.compile(r"(?i)(api[_-]?key|token|secret|password)\s*[:=]\s*['\"]?[A-Za-z0-9._\-]{8,}"),
]


def redact_transcript(text: str) -> str:
    out = text
    for pat in _SECRET_PATTERNS:
        out = pat.sub(r"\1[REDACTED]", out) if pat.groups else pat.sub("[REDACTED]", out)
    return out


@dataclass
class ProofRecord:
    finding_id: str
    endpoint: str
    method: str
    status_code: int
    request_sha256: str
    response_sha256: str
    recorded_at: str
    artifact_path: str


class ProofBundleWriter:
    def __init__(self, out_dir: Path):
        self.out_dir = Path(out_dir)
        self.transcripts_dir = self.out_dir / "transcripts"
        self.transcripts_dir.mkdir(parents=True, exist_ok=True)
        self.records: list[ProofRecord] = []

    def record_exchange(
        self,
        *,
        finding_id: str,
        endpoint: str,
        method: str,
        status_code: int,
        request_raw: str,
        response_raw: str,
    ) -> ProofRecord:
        req_clean = redact_transcript(request_raw)
        resp_clean = redact_transcript(response_raw)
        req_hash = hashlib.sha256(req_clean.encode("utf-8")).hexdigest()
        resp_hash = hashlib.sha256(resp_clean.encode("utf-8")).hexdigest()
        ts = datetime.now(timezone.utc).isoformat()

        blob = {
            "finding_id": finding_id,
            "endpoint": endpoint,
            "method": method.upper(),
            "status_code": int(status_code),
            "recorded_at": ts,
            "request_sha256": req_hash,
            "response_sha256": resp_hash,
            "request": req_clean,
            "response": resp_clean,
        }
        digest = hashlib.sha256(json.dumps(blob, sort_keys=True).encode("utf-8")).hexdigest()[:16]
        fname = f"{finding_id}_{digest}.json"
        fpath = self.transcripts_dir / fname
        fpath.write_text(json.dumps(blob, indent=2), encoding="utf-8")

        rec = ProofRecord(
            finding_id=finding_id,
            endpoint=endpoint,
            method=method.upper(),
            status_code=int(status_code),
            request_sha256=req_hash,
            response_sha256=resp_hash,
            recorded_at=ts,
            artifact_path=str(fpath.relative_to(self.out_dir)),
        )
        self.records.append(rec)
        return rec

    def write_manifest(self, engagement_id: str) -> Path:
        manifest_path = self.out_dir / "proof_manifest.json"
        entries = [r.__dict__ for r in self.records]
        bundle_hash = hashlib.sha256(json.dumps(entries, sort_keys=True).encode("utf-8")).hexdigest()
        payload = {
            "engagement_id": engagement_id,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "record_count": len(entries),
            "bundle_sha256": bundle_hash,
            "records": entries,
        }
        manifest_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return manifest_path

#!/usr/bin/env python3
"""
SAINT-Toolkit Enterprise CLI Runner
Supports authenticated headers/cookies, custom path lists, configurable Nmap port/service scans,
scan-over-scan diffing (--compare), and Markdown + Word (.docx) executive export.
"""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Optional

from saint_vapt_core import (
    Finding,
    build_markdown_report,
    calculate_risk_score,
    diff_scans,
    run_http_security_checks,
    export_executive_pdf,
    save_scan_json,
)

DEFAULT_PATHS = [
    "/",
    "/login",
    "/admin",
    "/api",
]


def load_scan_json(path: str) -> list[Finding]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    findings: list[Finding] = []
    for item in raw:
        findings.append(
            Finding(
                finding_id=item["finding_id"],
                title=item["title"],
                target=item["target"],
                endpoint=item["endpoint"],
                severity=item["severity"],
                cwe=item["cwe"],
                cve=item.get("cve"),
                confidence=item.get("confidence", "Confirmed"),
                status=item.get("status", "Open"),
                evidence=item.get("evidence", ""),
                impact=item.get("impact", ""),
                remediation=item.get("remediation", ""),
                verification_cmd=item.get("verification_cmd", ""),
                tags=item.get("tags", []),
            )
        )
    return findings


def run_nmap_port_check(
    host: str,
    target_url: str,
    ports: str = "80,443,22,3000,8080,8443",
    service_version: bool = False,
    start_idx: int = 1,
) -> list[Finding]:
    if not shutil.which("nmap"):
        return []

    cmd = ["nmap", "-Pn", "-T4"]
    if service_version:
        cmd.append("-sV")
    cmd.extend(["-p", ports, host])

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=False)
    except (subprocess.SubprocessError, OSError) as exc:
        return [
            Finding(
                finding_id=f"SAINT-{start_idx:03d}",
                title="Nmap Port Check Skipped/Failed",
                target=target_url,
                endpoint=f"host://{host}",
                severity="Informational",
                cwe="CWE-000",
                confidence="Confirmed",
                status="Accepted Baseline",
                evidence=str(exc),
                remediation="Verify Nmap permissions or run port checks separately.",
                tags=["nmap", "baseline"],
            )
        ]

    open_entries: list[str] = []
    open_ports: list[str] = []
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 2 and "/tcp" in parts[0] and parts[1] == "open":
            open_ports.append(parts[0])
            svc_desc = " ".join(parts[2:]) if len(parts) > 2 else ""
            open_entries.append(f"{parts[0]} ({svc_desc})" if svc_desc else parts[0])

    unexpected = [p for p in open_ports if not p.startswith(("80/", "443/"))]
    cmd_str = " ".join(cmd)
    if unexpected:
        return [
            Finding(
                finding_id=f"SAINT-{start_idx:03d}",
                title="Unexpected Open TCP Ports Detected",
                target=target_url,
                endpoint=f"host://{host}",
                severity="Medium",
                cwe="CWE-200",
                confidence="Confirmed",
                status="Open",
                evidence=f"Open services: {', '.join(open_entries)} (Unexpected: {', '.join(unexpected)})",
                impact="Non-standard external ports may expose administrative, database, or internal services.",
                remediation="Restrict non-HTTP/HTTPS ports via host firewall or cloud security groups.",
                verification_cmd=cmd_str,
                tags=["nmap", "ports"],
            )
        ]

    return [
        Finding(
            finding_id=f"SAINT-{start_idx:03d}",
            title="Open Network Ports Baseline (HTTP/HTTPS Only)",
            target=target_url,
            endpoint=f"host://{host}",
            severity="Informational",
            cwe="CWE-000",
            confidence="Confirmed",
            status="Accepted Baseline",
            evidence=f"Open TCP services: {', '.join(open_entries) if open_entries else 'none detected in scoped set'}",
            impact="Expected web exposure baseline for standard HTTPS web traffic.",
            remediation="No change required unless additional ports are exposed.",
            verification_cmd=cmd_str,
            tags=["nmap", "baseline"],
        )
    ]


def export_docx_report(
    docx_path: Path,
    target: str,
    findings: list[Finding],
    prev_findings: Optional[list[Finding]] = None,
    env_multiplier: float = 0.75,
) -> bool:
    try:
        from docx import Document
        from docx.shared import Pt, RGBColor
    except ImportError:
        return False

    doc = Document()
    score, rating = calculate_risk_score(findings, env_multiplier=env_multiplier)
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    title = doc.add_heading("SAINT-Toolkit Enterprise VAPT Report", level=0)
    for run in title.runs:
        run.font.color.rgb = RGBColor(0x1B, 0x36, 0x5D)

    meta = doc.add_paragraph()
    meta.add_run(f"Target Scoped: {target}  |  Generated: {generated_at}  |  Overall Risk: {score}/10.0 ({rating})").bold = True

    doc.add_heading("1. Executive Summary & Risk Posture", level=1)
    counts = {
        s: sum(1 for f in findings if f.status == "Open" and f.severity == s)
        for s in ["Critical", "High", "Medium", "Low", "Informational"]
    }
    doc.add_paragraph(
        f"Open Findings Breakdown — Critical: {counts['Critical']} | High: {counts['High']} | "
        f"Medium: {counts['Medium']} | Low: {counts['Low']} | Informational: {counts['Informational']}"
    )

    if not args.no_pdf:
        cli_ai_brief = _maybe_generate_cli_ai_brief(args.target, findings, args.env_multiplier, getattr(args, 'ai_brief', False))
        if _export_pdf_with_optional_brief(str(pdf_path), args.target, findings, prev_findings, args.env_multiplier, cli_ai_brief):
            print(f"[+] PDF saved:    {pdf_path}")
        else:
            print("[!] weasyprint not installed; skipped .pdf export (install with: pip install weasyprint)")

    if prev_findings is not None:
        delta = diff_scans(prev_findings, findings)
        doc.add_heading("2. Scan-over-Scan Delta", level=1)
        doc.add_paragraph(
            f"Newly Identified: {len(delta['new'])}  |  Still Open (Persistent): {len(delta['persistent'])}  |  "
            f"Remediated Since Last Run: {len(delta['remediated'])}"
        )

    doc.add_heading("3. Findings Matrix", level=1)
    table = doc.add_table(rows=1, cols=5)
    table.style = "Table Grid"
    hdr_cells = table.rows[0].cells
    for idx, label in enumerate(["ID", "Severity", "Finding & CWE", "Endpoint", "Status"]):
        hdr_cells[idx].text = label
        for p in hdr_cells[idx].paragraphs:
            for r in p.runs:
                r.bold = True

    for f in findings:
        row = table.add_row().cells
        row[0].text = f.finding_id
        row[1].text = f.severity
        row[2].text = f"{f.title} ({f.cwe})" + (f" / {f.cve}" if f.cve else "")
        row[3].text = f.endpoint
        row[4].text = f.status

    doc.add_heading("4. Technical Evidence & Remediation Playbook", level=1)
    for f in findings:
        doc.add_heading(f"{f.finding_id} — {f.title} [{f.severity}]", level=2)
        p = doc.add_paragraph()
        p.add_run("Endpoint: ").bold = True
        p.add_run(f"{f.endpoint}   ")
        p.add_run("CWE: ").bold = True
        p.add_run(f"{f.cwe}   ")
        p.add_run("Confidence: ").bold = True
        p.add_run(f"{f.confidence}   ")
        p.add_run("Status: ").bold = True
        p.add_run(f.status)

        ev = doc.add_paragraph()
        ev.add_run("Evidence: ").bold = True
        ev.add_run(f.evidence)

        imp = doc.add_paragraph()
        imp.add_run("Impact: ").bold = True
        imp.add_run(f.impact or "See technical evidence.")

        rem = doc.add_paragraph()
        rem.add_run("Remediation: ").bold = True
        rem.add_run(f.remediation)

        if f.verification_cmd:
            vc = doc.add_paragraph()
            vc.add_run("Verification Command: ").bold = True
            run_cmd = vc.add_run(f.verification_cmd)
            run_cmd.font.name = "Courier New"
            run_cmd.font.size = Pt(9)

    doc.save(str(docx_path))
    return True


def parse_headers(header_list: list[str], cookie_str: str) -> dict[str, str]:
    headers: dict[str, str] = {}
    for item in header_list:
        if ":" in item:
            k, v = item.split(":", 1)
            headers[k.strip()] = v.strip()
    if cookie_str.strip():
        headers["Cookie"] = cookie_str.strip()
    return headers



def _maybe_generate_cli_ai_brief(target_url: str, findings: list, env_multiplier: float, enabled: bool) -> str | None:
    if not enabled:
        return None
    from core.ai_brief import generate_ai_brief

    normalized = []
    sev_weights = {"Critical": 4.0, "High": 3.0, "Medium": 1.5, "Low": 0.5}
    raw_score = 0.0
    highest = "INFO"
    rank = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

    for f in findings or []:
        if isinstance(f, dict):
            sev = str(f.get("severity", "Info"))
            normalized.append(f)
        else:
            sev = str(getattr(f, "severity", "Info"))
            ev_raw = getattr(f, "evidence", "")
            ev = ev_raw if isinstance(ev_raw, dict) else {"probe": "cli_check", "detail": str(ev_raw)}
            normalized.append({
                "severity": sev,
                "category": getattr(f, "title", getattr(f, "category", "Finding")),
                "endpoint": getattr(f, "endpoint", target_url),
                "status": getattr(f, "status", "Observed"),
                "cwe": getattr(f, "cwe", "N/A"),
                "evidence": ev,
            })
        raw_score += sev_weights.get(sev, 0.0)
        up = sev.upper()
        if rank.get(up, 0) > rank.get(highest, 0):
            highest = up

    score = round(min(10.0, raw_score * float(env_multiplier or 1.0)), 1)
    rating = highest if highest != "INFO" else ("LOW" if score > 0 else "INFO")
    return generate_ai_brief(
        target_url=target_url,
        risk_score=score,
        rating=rating,
        findings=normalized,
        chains=[],
    )


def _export_pdf_with_optional_brief(pdf_path: str, target: str, findings: list, prev_findings: list, env_multiplier: float, ai_brief: str | None) -> bool:
    import inspect
    fn = export_executive_pdf
    try:
        sig = inspect.signature(fn)
        accepts_kw = "ai_brief" in sig.parameters or any(
            prm.kind == inspect.Parameter.VAR_KEYWORD for prm in sig.parameters.values()
        )
    except (TypeError, ValueError):
        accepts_kw = False

    if accepts_kw and ai_brief:
        return bool(fn(pdf_path, target, findings, prev_findings, env_multiplier, ai_brief=ai_brief))
    return bool(fn(pdf_path, target, findings, prev_findings, env_multiplier))


def main() -> int:
    parser = argparse.ArgumentParser(description="SAINT-Toolkit Enterprise VAPT Scanner & Reporter")
    parser.add_argument("--target", required=True, help="Base target URL (e.g., https://example.org)")
    parser.add_argument("--paths", nargs="*", default=None, help="Paths to probe")
    parser.add_argument("--paths-file", default="", help="Optional file containing one URL path per line")
    parser.add_argument("--header", action="append", default=[], help='Custom HTTP header, e.g. "Authorization: Bearer <token>"')
    parser.add_argument("--cookie", default="", help='Session cookie string, e.g. "session=abc123; csrf=xyz"')
    parser.add_argument("--env-multiplier", type=float, default=0.75, help="Risk multiplier (0.75 UAT/staging, 1.0 Prod)")
    parser.add_argument("--with-nmap", action="store_true", help="Include Nmap TCP port baseline check")
    parser.add_argument("--ports", default="80,443,22,3000,8080,8443", help="TCP port list/range for Nmap (e.g., 1-1000 or 80,443,8080)")
    parser.add_argument("--nmap-sv", action="store_true", help="Enable Nmap service/version detection (-sV)")
    parser.add_argument("--nmap-host", default="", help="Override hostname/IP for Nmap")
    parser.add_argument("--no-tls-check", action="store_true", help="Disable TLS certificate inspection")
    parser.add_argument("--no-cors-check", action="store_true", help="Disable CORS & HTTP OPTIONS checks")
    parser.add_argument("--compare", default="", help="Path to previous scan JSON for delta comparison")
    parser.add_argument("--docx", action="store_true", help="Also generate an executive/technical .docx report")
    parser.add_argument("--no-pdf", action="store_true", help="Skip automatic executive PDF report generation")
    parser.add_argument("--out-dir", default="scans", help="Output directory for scan artifacts")
    parser.add_argument("--ai-brief", action="store_true", help="Generate redacted local Ollama executive brief")
    args = parser.parse_args()

    paths = list(args.paths) if args.paths else list(DEFAULT_PATHS)
    if args.paths_file:
        extra = [
            line.strip()
            for line in Path(args.paths_file).read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        paths.extend(extra)

    custom_headers = parse_headers(args.header, args.cookie)

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    findings = run_http_security_checks(
        args.target,
        paths,
        custom_headers=custom_headers or None,
        check_tls_cert=not args.no_tls_check,
        check_cors_methods=not args.no_cors_check,
    )

    if args.with_nmap:
        host = args.nmap_host.strip()
        if not host:
            host = args.target.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
        findings.extend(
            run_nmap_port_check(
                host,
                args.target,
                ports=args.ports,
                service_version=args.nmap_sv,
                start_idx=len(findings) + 1,
            )
        )

    for i, f in enumerate(findings, start=1):
        f.finding_id = f"SAINT-{i:03d}"

    prev_findings: Optional[list[Finding]] = None
    if args.compare:
        prev_findings = load_scan_json(args.compare)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    safe_host = args.target.split("://", 1)[-1].replace("/", "_").replace(":", "_")
    json_path = out_dir / f"{safe_host}_{stamp}.json"
    md_path = out_dir / f"{safe_host}_{stamp}.md"
    docx_path = out_dir / f"{safe_host}_{stamp}.docx"
    pdf_path = out_dir / f"{safe_host}_{stamp}.pdf"

    save_scan_json(str(json_path), findings)
    report_md = build_markdown_report(
        target=args.target,
        findings=findings,
        prev_findings=prev_findings,
        env_multiplier=args.env_multiplier,
    )
    md_path.write_text(report_md, encoding="utf-8")

    score, rating = calculate_risk_score(findings, env_multiplier=args.env_multiplier)
    print(f"[+] Scan complete: {len(findings)} finding(s) | Overall Risk: {score}/10.0 ({rating})")
    print(f"[+] JSON saved:   {json_path}")
    print(f"[+] Report saved: {md_path}")

    if args.docx:
        if export_docx_report(docx_path, args.target, findings, prev_findings, args.env_multiplier):
            print(f"[+] DOCX saved:   {docx_path}")
        else:
            print("[!] python-docx not installed; skipped .docx export (install with: pip install python-docx)")

    if not args.no_pdf:
        cli_ai_brief = _maybe_generate_cli_ai_brief(args.target, findings, args.env_multiplier, getattr(args, 'ai_brief', False))
        if _export_pdf_with_optional_brief(str(pdf_path), args.target, findings, prev_findings, args.env_multiplier, cli_ai_brief):
            print(f"[+] PDF saved:    {pdf_path}")
        else:
            print("[!] weasyprint not installed; skipped .pdf export (pip install weasyprint)")

    if prev_findings is not None:
        delta = diff_scans(prev_findings, findings)
        print(f"[+] Delta -> New: {len(delta['new'])} | Persistent: {len(delta['persistent'])} | Remediated: {len(delta['remediated'])}")

    return 0


if __name__ == "__main__":
    sys.exit(main())

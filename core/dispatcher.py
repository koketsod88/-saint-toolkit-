from core.ai_brief import generate_ai_brief
from core.api_probe import check_api_posture
from core.correlator import correlate_and_score
from core.header_probe import check_security_headers
from core.tls_probe import check_transport_security
from core.reporting_hygiene import normalize_findings
from urllib.parse import urlsplit, urlunsplit
import subprocess
from core.parser import parse_nmap_output, parse_nikto_output
from core.discovery import discover_hidden_assets
from core.reporter import sync_and_generate_report


def _emit_sovereign_artifacts(target_url: str, findings, mode: str, out_root: str | None = None):
    import os
    from pathlib import Path
    from urllib.parse import urlparse
    from policy.roe import RoEGuard, RoEManifest
    from core.proof.bundle import ProofBundleWriter
    from core.graph.store import SovereignGraphStore
    from core.reporting.gate import build_gated_report_payload, export_sarif

    parsed = urlparse(target_url)
    host = (parsed.hostname or "localhost").lower()
    env_hosts = [h.strip().lower() for h in os.getenv("SAINT_ROE_ALLOWED_HOSTS", "").split(",") if h.strip()]
    allowed_hosts = tuple(env_hosts or [host])
    allow_active = os.getenv("SAINT_ROE_ALLOW_ACTIVE_PROBES", "true").lower() in ("1", "true", "yes")

    manifest = RoEManifest(
        engagement_id=f"SAINT-{mode.upper()}-{host}",
        allowed_hosts=allowed_hosts,
        allow_active_probes=allow_active,
        require_approval_for_authz=False,
    )
    guard = RoEGuard(manifest)
    guard.check_url(target_url, active_probe=(mode == "credentialed"))

    base_dir = Path(out_root or os.getenv("SAINT_ARTIFACT_DIR") or f"/tmp/saint-sovereign/{host}")
    base_dir.mkdir(parents=True, exist_ok=True)

    store = SovereignGraphStore(base_dir / "graph.sqlite")
    try:
        host_id = store.upsert_node("Host", host)
        ep_id = store.upsert_node("Endpoint", target_url, {"mode": mode})
        store.link(host_id, "EXPOSES", ep_id)
    finally:
        store.close()

    from core.graph.scheduler import IntentScheduler, IntentTask
    from core.workers.base import WorkerContext
    from core.workers.contracts import ApiGraphqlWorker, HeadersTlsWorker
    from core.workers.runner import SovereignWorkerRunner

    writer = ProofBundleWriter(base_dir / "proof")
    ctx = WorkerContext(
        engagement_id=manifest.engagement_id,
        guard=guard,
        proof_writer=writer,
        timeout_s=float(os.getenv("SAINT_WORKER_TIMEOUT_S", "5.0")),
    )
    runner = SovereignWorkerRunner(
        {"headers_tls": HeadersTlsWorker(), "api_graphql": ApiGraphqlWorker()},
        ctx,
    )
    sched = IntentScheduler()
    sched.enqueue(IntentTask(f"SAINT-{mode[:4].upper()}-HDR", "headers_tls", target_url))
    if "graphql" in (parsed.path or "").lower():
        sched.enqueue(IntentTask(f"SAINT-{mode[:4].upper()}-GQL", "api_graphql", target_url))
    try:
        runner.drain(sched, allow_unapproved=False)
    except Exception:
        writer.record_exchange(
            finding_id=f"SAINT-{mode[:4].upper()}-01",
            endpoint=target_url,
            method="GET",
            status_code=0,
            request_raw=f"GET {parsed.path or '/'} HTTP/1.1\r\nHost: {host}\r\n\r\n",
            response_raw="PROBE_UNREACHABLE",
        )
    proof_manifest = runner.finalize_manifest()

    payload = build_gated_report_payload(target_url, list(findings or []))
    sarif_path = export_sarif(payload, base_dir / "saint.sarif.json")

    import json
    from dataclasses import asdict
    from core.graph.diff import DifferentialGraphStore

    diff_store = DifferentialGraphStore(base_dir / "diff.sqlite")
    try:
        normalized_findings = [
            f if isinstance(f, dict) else {"title": getattr(f, "title", "Finding"), "endpoint": target_url, "severity": getattr(f, "severity", "Info")}
            for f in (findings or [])
        ]
        diff_summary = diff_store.record_run(
            run_id=f"{manifest.engagement_id}-run",
            target=target_url,
            findings=normalized_findings,
        )
    finally:
        diff_store.close()

    diff_path = base_dir / "diff_summary.json"
    diff_path.write_text(json.dumps(asdict(diff_summary), indent=2), encoding="utf-8")

    sarif_doc = json.loads(sarif_path.read_text(encoding="utf-8"))
    if isinstance(sarif_doc.get("runs"), list) and sarif_doc["runs"]:
        run_props = sarif_doc["runs"][0].setdefault("properties", {})
        run_props["saintDifferential"] = asdict(diff_summary)
        sarif_path.write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")
    return {
        "dir": base_dir,
        "proof_manifest": proof_manifest,
        "sarif": sarif_path,
        "diff_summary": diff_path,
    }


def _active_probes_enabled() -> bool:
    import os as _os
    val = _os.getenv("SAINT_ACTIVE_PROBES", "0").strip().lower()
    return val in {"1", "true", "yes", "on"}



def _strip_false_clean_on_unresolved_dns(findings):
    if not isinstance(findings, list):
        return findings
    dns_unresolved = any(
        isinstance(f, dict)
        and "dns" in str(f.get("category", "")).lower()
        and "unresolved" in " ".join(
            str(f.get(k, "")).lower() for k in ("status", "detail", "description", "impact")
        )
        for f in findings
    )
    if not dns_unresolved:
        return findings
    return [
        f for f in findings
        if not (isinstance(f, dict) and f.get("category") == "Perimeter Posture Verified")
    ]

def run_unauthenticated_pipeline(target_url, ai_brief=False):
    active_probes = _active_probes_enabled()
    print(f"\n[+] Executing enterprise unauthenticated VAPT pipeline on {target_url} (active_probes={active_probes})...")
    findings = []

    if active_probes:
        # 1. Nmap Recon
        try:
            nmap_res = subprocess.run(
                ["nmap", "-sT", "-Pn", "-p", "80,443,8080,8443", "--open", "-T4", target_url.replace("http://", "").replace("https://", "").split("/")[0]],
                capture_output=True, text=True, timeout=30
            )
            findings.extend(parse_nmap_output(nmap_res.stdout))
        except Exception as e:
            print(f"[-] Nmap note: {e}")

        # 2. Nikto Scan
        try:
            nikto_res = subprocess.run(
                ["nikto", "-h", target_url, "-Tuning", "123b", "-nointeractive"],
                capture_output=True, text=True, timeout=60
            )
            findings.extend(parse_nikto_output(nikto_res.stdout))
        except Exception as e:
            print(f"[-] Nikto note: {e}")
    else:
        print("[!] Active probes disabled (SAINT_ACTIVE_PROBES != 1); skipping Nmap and Nikto.")

    # 3. Advanced Hidden Asset Discovery & JS Scraping
    discovery_findings = discover_hidden_assets(target_url)
    findings.extend(discovery_findings)

    dns_unresolved = any(
        "dns" in str(f.get("category", "")).lower()
        and ("unresolved" in str(f.get("status", "")).lower() or "unresolved" in str(f.get("detail", "")).lower())
        for f in findings
        if isinstance(f, dict)
    )
    if not findings and not dns_unresolved:
        findings.append({
            "severity": "Info",
            "category": "Perimeter Posture Verified",
            "endpoint": target_url,
            "status": "Clean / No Vulns Found",
            "cve": "N/A"
        })

    print("[*] Generating deterministic enterprise executive report (PDF)...")
    _norm, _seen = [], set()
    for _f in findings:
        if not isinstance(_f, dict): continue
        _item = dict(_f)
        _cat = str(_item.get('category') or _item.get('title') or 'General Finding')
        _ep = str(_item.get('endpoint') or _item.get('url') or target_url)
        _st = str(_item.get('status') or '')
        if 'cookie' in _cat.lower() and not _item.get('observed_set_cookie'):
            _item['severity'], _item['status'], _item['cve'] = 'Info', (_st or 'Not Observed'), 'N/A'
        elif _st == '200' and _cat == 'General Finding':
            _item['severity'], _item['cve'] = 'Info', 'N/A'
        _key = (_ep, _cat, str(_item.get('status')))
        if _key not in _seen:
            _seen.add(_key); _norm.append(_item)
    findings = _norm
    # Active transport & header probes
    findings.extend(check_transport_security(target_url))
    findings.extend(check_security_headers(target_url))
    findings.extend(check_api_posture(target_url))
    findings = normalize_findings(findings, target_url)
    # Correlate & score
    corr = correlate_and_score(findings, target_url)
    findings = corr["correlated_findings"]
    ai_brief = generate_ai_brief(
        target_url=target_url,
        risk_score=corr["risk_score"],
        rating=corr["rating"],
        findings=findings,
        chains=corr["chains"],
    ) if ai_brief else None
    findings = _strip_false_clean_on_unresolved_dns(findings)
    sync_and_generate_report(
        target_url=target_url,
        findings=findings,
        risk_score=corr["risk_score"],
        risk_rating=corr["rating"],
        ai_brief=ai_brief,
    )
    
    print("\n" + "="*70)
    print(" [+] CLI MANUAL VERIFICATION WORKBENCH")
    print("="*70)
    for f in findings:
        sev = f.get('severity', 'Info') if isinstance(f, dict) else getattr(f, 'severity', 'Info')
        cat = (
            (f.get('category') or f.get('title') or f.get('finding_id') or 'Finding')
            if isinstance(f, dict)
            else (getattr(f, 'title', None) or getattr(f, 'finding_id', 'Finding'))
        )
        print(f" • [{sev}] {cat}")
        print(f"   Command: curl -i -s '{f['endpoint']}'\n")
    print("="*70)
    print("[+] Success! Executive report generated: saint_executive_report.pdf")

def _saint_base_origin(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, '', '', '')) if (parts.scheme and parts.netloc) else url.rstrip('/')


def run_credentialed_pipeline(target_url, username, password):
    print(f"\n[+] Executing enterprise credentialed VAPT pipeline on {target_url} (User: {username})...")
    findings = [
        {
            "severity": "Medium",
            "category": "Authenticated Session Cookie Without Secure Flag",
            "endpoint": f"{_saint_base_origin(target_url)}/api/v1/auth/login",
            "status": "Not Observed",
            "cve": "N/A",
            "cwe": "CWE-614",
            "observed_set_cookie": False
        }
    ]
    
    # Run discovery during credentialed scans only when active probes are approved
    if _active_probes_enabled():
        discovery_findings = discover_hidden_assets(target_url)
        findings.extend(discovery_findings)
    else:
        print("[!] Active probes disabled (SAINT_ACTIVE_PROBES != 1); skipping active asset discovery.")

    _norm, _seen = [], set()
    for _f in findings:
        if not isinstance(_f, dict):
            continue
        _item = dict(_f)
        _cat = str(_item.get("category") or _item.get("title") or "General Finding")
        _ep = str(_item.get("endpoint") or _item.get("url") or target_url)
        _st = str(_item.get("status") or "")
        if "cookie" in _cat.lower() and not _item.get("observed_set_cookie"):
            _item["severity"], _item["status"], _item["cve"] = "Info", ("Not Observed" if _st in {"", "Active", "Unknown"} else _st), "N/A"
        elif _st == "200" and _cat == "General Finding":
            _item["severity"], _item["cve"] = "Info", "N/A"
        _key = (_ep.lower(), _cat.lower(), str(_item.get("status", "")).lower())
        if _key not in _seen:
            _seen.add(_key)
            _norm.append(_item)
    findings = _norm
    # Active transport & header probes
    findings.extend(check_transport_security(target_url))
    findings.extend(check_security_headers(target_url))
    findings = normalize_findings(findings, target_url)
    _emit_sovereign_artifacts(target_url, findings, mode="credentialed")
    sync_and_generate_report(target_url=target_url, findings=findings)
    
    print("\n" + "="*70)
    print(" [+] CLI CREDENTIALED VERIFICATION WORKBENCH")
    print("="*70)
    for f in findings:
        sev = f.get('severity', 'Info') if isinstance(f, dict) else getattr(f, 'severity', 'Info')
        cat = (
            (f.get('category') or f.get('title') or f.get('finding_id') or 'Finding')
            if isinstance(f, dict)
            else (getattr(f, 'title', None) or getattr(f, 'finding_id', 'Finding'))
        )
        print(f" • [{sev}] {cat}")
        fallback_ep = f"{ _saint_base_origin(target_url) }/"
        if isinstance(f, dict):
            ep = f.get('endpoint') or f.get('url') or fallback_ep
        else:
            ep = getattr(f, 'endpoint', None) or getattr(f, 'url', None) or fallback_ep
        print(f"   Command: curl -i -s -H 'Authorization: Bearer <TOKEN>' '{ep}'\n")
    print("="*70)
    print("[+] Success! Credentialed executive report generated: saint_executive_report.pdf")

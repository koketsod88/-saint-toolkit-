import re
from core.reporting_hygiene import clean_evidence_string, partition_findings_for_report
from datetime import datetime, timezone
from xml.sax.saxutils import escape as _xml_escape
import os
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors

def _bucket_findings(findings):
    vulns, hardening, inventory = [], [], []
    for f in findings:
        status = (f.get("status") or "").strip().lower()
        if status == "not observed":
            continue
        cat = (f.get("category") or "").lower()
        ctx = f"{f.get('endpoint', '')} {f.get('title', '')} {f.get('evidence', '')}".lower()
        if any(tok in ctx for tok in (
            "start time:", "end time:", "host(s) tested", "scan terminated:",
            "no cgi directories found", "no remediation required",
            "no exploitable vulnerabilities", "alt-svc", "cf-ray",
        )):
            inventory.append(f)
            continue
        sev = (f.get("severity") or "Info").lower()
        if "tech-stack fingerprinting header" in cat or "missing http security headers" in cat:
            hardening.append(f)
        elif sev in ("critical", "high", "medium", "low"):
            vulns.append(f)
        else:
            inventory.append(f)
    return vulns, hardening, inventory


def _format_evidence(f):
    ev = f.get("evidence")
    if not ev:
        return ""
    if isinstance(ev, str):
        cleaned = re.sub(r"\$+", " ", ev.replace("`", ""))
        cleaned = re.sub(r"\s*\|\s*", " | ", cleaned)
        cleaned = re.sub(r"\s{2,}", " ", cleaned).strip()
        return "<br/><b>Evidence:</b> " + _xml_escape(cleaned) if cleaned else ""
    if not isinstance(ev, dict):
        return "<br/><b>Evidence:</b> " + _xml_escape(clean_evidence_string(str(ev)))
    parts = [f"probe={ev.get('probe', 'unknown')}"]
    if "status_code" in ev:
        parts.append(f"http={ev['status_code']}")
    if ev.get("observed_at"):
        parts.append(f"utc={ev['observed_at']}")
    return "<br/><b>Evidence:</b> " + _xml_escape(" | ".join(parts))


def _build_findings_table(title, rows, target_url, empty_note, cell_header_style, cell_style, section_heading, findings=None):
    elems = [Paragraph(title, section_heading)]
    table_data = [[
        Paragraph("Severity", cell_header_style),
        Paragraph("Vulnerability & CVE", cell_header_style),
        Paragraph("Endpoint / Context", cell_header_style),
        Paragraph("Description & Remediation", cell_header_style),
    ]]
    table_styles = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1a365d")),
        ("ALIGN", (0, 0), (-1, -1), "LEFT"),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e0")),
    ]

    if not rows:
        unresolved_dns = _has_unresolved_dns(findings or [])
        sev_markup = (
            "<font color='#b7791f'><b>Inconclusive</b></font>"
            if unresolved_dns
            else "<font color='#2f855a'><b>Clean</b></font>"
        )
        row_bg = colors.HexColor("#fefcbf") if unresolved_dns else colors.HexColor("#f0fff4")
        table_data.append([
            Paragraph(sev_markup, cell_style),
            Paragraph("Inconclusive<br/><b>DNS Unresolved</b>" if unresolved_dns else "None Identified<br/><b>N/A</b>", cell_style),
            Paragraph(_xml_escape(_sanitize_pdf_text(target_url)), cell_style),
            Paragraph(_xml_escape(empty_note), cell_style),
        ])
        table_styles.append(("BACKGROUND", (0, 1), (-1, 1), row_bg))
    else:
        for idx, f in enumerate(rows, start=1):
            sev = f.get("severity", "Info")
            cat = f.get("category", "General Finding")
            raw_cve = f.get("cve")
            if not raw_cve or (raw_cve == "CVE-2023-38408" and "cookie" in cat.lower()):
                cve = f.get("cwe") or ("CWE-614" if "cookie" in cat.lower() else "N/A")
            else:
                cve = raw_cve
            endpoint = f.get("endpoint", target_url)
            status = f.get("status", "Active")

            if sev in ("Critical", "High"):
                sev_color = "#9b2c2c"
                row_bg = colors.HexColor("#fff5f5")
            elif sev == "Medium":
                sev_color = "#c05621"
                row_bg = colors.HexColor("#fffaf0")
            elif sev == "Low":
                sev_color = "#b7791f"
                row_bg = colors.HexColor("#fffff0")
            else:
                sev_color = "#2b6cb0"
                row_bg = colors.HexColor("#f7fafc")

            table_styles.append(("BACKGROUND", (0, idx), (-1, idx), row_bg))

            sev_p = Paragraph(f"<font color='{sev_color}'><b>{_xml_escape(_sanitize_pdf_text(sev))}</b></font>", cell_style)
            vuln_p = Paragraph(f"{_xml_escape(_sanitize_pdf_text(cat))}<br/><b>{_xml_escape(_sanitize_pdf_text(cve))}</b>", cell_style)
            ep_p = Paragraph(_xml_escape(_sanitize_pdf_text(endpoint)), cell_style)

            impact_txt = _xml_escape(str(f.get("impact") or "Scoped check telemetry; no confirmed exploitability."))
            rem_txt = _xml_escape(str(f.get("remediation") or "Validate controls and apply endpoint-specific hardening."))
            ev_line = _format_evidence(f)
            desc_p = Paragraph(
                f"<b>Status:</b> {_xml_escape(_sanitize_pdf_text(status))}<br/>"
                f"<b>Impact:</b> {impact_txt}<br/>"
                f"<b>Remediation:</b> {rem_txt}{ev_line}",
                cell_style,
            )
            table_data.append([sev_p, vuln_p, ep_p, desc_p])

    tbl = Table(table_data, colWidths=[76, 125, 130, 197], repeatRows=1)
    tbl.setStyle(TableStyle(table_styles))
    elems.append(tbl)
    elems.append(Spacer(1, 10))
    return elems



def _sanitize_pdf_text(val: object) -> str:
    txt = "" if val is None else str(val)
    txt = txt.replace("Al-Recon", "AI-Recon").replace("Al-assisted", "AI-assisted")
    txt = re.sub(r"\$\|+|\|+\$", " ", txt)
    txt = re.sub(r"\s*\|\s*", " | ", txt)
    txt = txt.replace("`", "")
    return re.sub(r"\s{2,}", " ", txt).strip()


def _has_unresolved_dns(findings) -> bool:
    for f in findings or []:
        if not isinstance(f, dict):
            continue
        cat = str(f.get("category", "")).lower()
        blob = " ".join(str(f.get(k, "")).lower() for k in ("status", "detail", "description", "impact"))
        if "dns" in cat and "unresolved" in blob:
            return True
    return False


def sync_and_generate_report(target_url, findings=None, filename="saint_executive_report.pdf", risk_score=None, risk_rating=None, ai_brief=None):
    _findings_list = list(findings or [])
    _actionable, _inventory = partition_findings_for_report(_findings_list)
    for _f in _actionable:
        if isinstance(_f.get('evidence'), str):
            _f['evidence'] = clean_evidence_string(_f['evidence'])
    findings = _actionable
    inventory_findings = _inventory
    if findings is None:
        findings = []

    doc = SimpleDocTemplate(filename, pagesize=letter, rightMargin=30, leftMargin=30, topMargin=30, bottomMargin=30)
    story = []
    styles = getSampleStyleSheet()

    # Typography & Styles
    title_style = ParagraphStyle(
        'ReportTitle', parent=styles['Heading1'], fontName='Helvetica-Bold', fontSize=22,
        textColor=colors.HexColor('#1a365d'), spaceAfter=4
    )
    meta_style = ParagraphStyle(
        'ReportMeta', parent=styles['Normal'], fontName='Helvetica', fontSize=9,
        textColor=colors.HexColor('#4a5568'), spaceAfter=12
    )
    section_heading = ParagraphStyle(
        'SectionHeading', parent=styles['Heading2'], fontName='Helvetica-Bold', fontSize=12,
        textColor=colors.HexColor('#2b6cb0'), spaceBefore=10, spaceAfter=4
    )
    body_style = ParagraphStyle(
        'ReportBody', parent=styles['Normal'], fontName='Helvetica', fontSize=9,
        textColor=colors.HexColor('#2d3748'), spaceAfter=8
    )
    cell_style = ParagraphStyle(
        'TableCell', parent=styles['Normal'], fontName='Helvetica', fontSize=8,
        textColor=colors.HexColor('#2d3748'), leading=10
    )
    cell_header_style = ParagraphStyle(
        'TableHeader', parent=styles['Normal'], fontName='Helvetica-Bold', fontSize=8,
        textColor=colors.white, leading=10
    )

    # 1. Title & Metadata
    story.append(Paragraph("SAINT-Toolkit Enterprise VAPT Report", title_style))
    story.append(Paragraph(f"<b>Target Scoped:</b> {_xml_escape(_sanitize_pdf_text(target_url))} &nbsp;|&nbsp; <b>Classification:</b> RESTRICTED / ENTERPRISE &nbsp;|&nbsp; <b>Generated:</b> {datetime.now(timezone.utc).strftime('%Y-%m-%d')}", meta_style))
    
    # 2. Executive Summary & Risk Score Matrix
    story.append(Paragraph("Executive Summary & Risk Posture", section_heading))
    summary_text = (
        f"An automated vulnerability assessment and penetration testing (VAPT) pipeline was executed against "
        f"<b>{_xml_escape(_sanitize_pdf_text(target_url))}</b> using the SAINT-Toolkit enterprise engine. Combines deterministic Nmap recon, "
        f"Nikto enumeration, and vulnerability signature analysis with deterministic rule-based validation and inventory separation."
    )
    story.append(Paragraph(summary_text, body_style))

    crit_count = sum(1 for f in _actionable if f.get("severity") == "Critical")
    high_count = sum(1 for f in _actionable if f.get("severity") == "High")
    med_count = sum(1 for f in _actionable if f.get("severity") == "Medium")
    low_count = sum(1 for f in _actionable if f.get("severity") == "Low")
    if risk_score is None:
        risk_score = round(min(10.0, float(crit_count * 4.0 + high_count * 3.0 + med_count * 1.5 + low_count * 0.5)), 1)
    else:
        risk_score = round(float(risk_score), 1)
    if risk_rating is None:
        risk_rating = (
            "CRITICAL" if (crit_count > 0 or risk_score >= 8.0)
            else "HIGH" if (high_count > 0 or risk_score >= 6.0)
            else "MEDIUM" if (med_count > 0 or risk_score >= 3.0)
            else "LOW" if risk_score > 0 else "INFO"
        )

    vulns, hardening, inventory = _bucket_findings(_actionable)
    inventory = list(_inventory) + list(inventory)
    _counted = list(vulns) + list(hardening)
    crit_count = sum(1 for f in _counted if f.get("severity") == "Critical")
    high_count = sum(1 for f in _counted if f.get("severity") == "High")
    med_count = sum(1 for f in _counted if f.get("severity") == "Medium")
    low_count = sum(1 for f in _counted if f.get("severity") == "Low")
    risk_score = round(min(10.0, float(crit_count * 4.0 + high_count * 3.0 + med_count * 1.5 + low_count * 0.5)), 1)
    risk_rating = (
        "CRITICAL" if (crit_count > 0 or risk_score >= 8.0)
        else "HIGH" if (high_count > 0 or risk_score >= 6.0)
        else "MEDIUM" if (med_count > 0 or risk_score >= 3.0)
        else "LOW" if risk_score > 0 else "INFO"
    )

    unresolved_dns_report = _has_unresolved_dns(findings or [])
    effective_rating = "INCONCLUSIVE" if unresolved_dns_report else risk_rating
    banner_bg = colors.HexColor('#fefcbf') if unresolved_dns_report else colors.HexColor('#edf2f7')
    banner_border = colors.HexColor('#d69e2e') if unresolved_dns_report else colors.HexColor('#cbd5e0')
    score_box_data = [[
        Paragraph(
            f"<b>Overall Risk Score: {risk_score}/10.0 ({effective_rating})</b><br/>"
            f"Critical: {crit_count} | High: {high_count} | Medium: {med_count} | Low: {low_count}",
            cell_style,
        )
    ]]
    score_table = Table(score_box_data, colWidths=[550])
    score_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), banner_bg),
        ('BOX', (0, 0), (-1, -1), 1, banner_border),
        ('PADDING', (0, 0), (-1, -1), 6),
    ]))
    story.append(score_table)
    story.append(Spacer(1, 8))
    if ai_brief:
        brief_html = _xml_escape(_sanitize_pdf_text(ai_brief)).replace("\n", "<br/>")
        brief_table = Table(
            [[Paragraph(f"<b>AI Executive Brief (Local Redacted Telemetry)</b><br/>{brief_html}", cell_style)]],
            colWidths=[550],
        )
        brief_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f7fafc")),
            ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#4a5568")),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(brief_table)
        story.append(Spacer(1, 8))

    # 3. Three-Table Executive Findings Layout
    _counted = vulns + hardening
    crit_count = sum(1 for f in _counted if f.get("severity") == "Critical")
    high_count = sum(1 for f in _counted if f.get("severity") == "High")
    med_count = sum(1 for f in _counted if f.get("severity") == "Medium")
    low_count = sum(1 for f in _counted if f.get("severity") == "Low")


    story.extend(_build_findings_table(
        "1. Verified Vulnerabilities",
        vulns,
        target_url,
        "Assessment inconclusive: target hostname could not be resolved; no confirmed findings verified." if _has_unresolved_dns(findings or []) else "No confirmed exploitable vulnerabilities identified within the scoped assessment.",
        cell_header_style,
        cell_style,
        section_heading,
        findings=findings,
    ))
    story.extend(_build_findings_table(
        "2. Hardening & AI-Recon Exposure",
        hardening,
        target_url,
        "Assessment inconclusive: transport/header baselines could not be verified due to DNS resolution failure." if _has_unresolved_dns(findings or []) else "No stack-fingerprinting headers or missing security header baselines detected.",
        cell_header_style,
        cell_style,
        section_heading,
        findings=findings,
    ))
    story.extend(_build_findings_table(
        "3. Attack Surface & Clean Perimeter Inventory",
        inventory,
        target_url,
        "No additional perimeter inventory records captured.",
        cell_header_style,
        cell_style,
        section_heading,
        findings=findings,
    ))

    doc.build(story)
    print(f"[+] Executive report successfully compiled: {filename}")

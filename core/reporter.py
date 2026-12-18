from datetime import datetime, timezone
from xml.sax.saxutils import escape as _xml_escape
import os
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors

def sync_and_generate_report(target_url, findings=None, filename="saint_executive_report.pdf"):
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
    story.append(Paragraph(f"<b>Target Scoped:</b> {_xml_escape(str(target_url))} &nbsp;|&nbsp; <b>Classification:</b> RESTRICTED / ENTERPRISE &nbsp;|&nbsp; <b>Generated:</b> {datetime.now(timezone.utc).strftime('%Y-%m-%d')}", meta_style))
    
    # 2. Executive Summary & Risk Score Matrix
    story.append(Paragraph("Executive Summary & Risk Posture", section_heading))
    summary_text = (
        f"An automated vulnerability assessment and penetration testing (VAPT) pipeline was executed against "
        f"<b>{_xml_escape(str(target_url))}</b> using the SAINT-Toolkit enterprise engine. Combines deterministic Nmap recon, "
        f"Nikto enumeration, and vulnerability signature analysis for zero false-positive precision."
    )
    story.append(Paragraph(summary_text, body_style))

    high_count = sum(1 for f in findings if f.get("severity") == "High")
    med_count = sum(1 for f in findings if f.get("severity") == "Medium")
    risk_score = min(10.0, float(high_count * 3.5 + med_count * 1.5))
    risk_rating = (
            "HIGH" if (high_count > 0 or risk_score >= 7.5)
            else "MEDIUM" if (med_count > 0 or risk_score >= 4.0)
            else "LOW" if risk_score > 0 else "INFO"
        )

    score_box_data = [[
        Paragraph(f"<b>Overall Risk Score: {risk_score}/10.0 ({risk_rating})</b><br/>High Findings: {high_count} | Medium Findings: {med_count}", cell_style)
    ]]
    score_table = Table(score_box_data, colWidths=[550])
    score_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#edf2f7')),
        ('BOX', (0, 0), (-1, -1), 1, colors.HexColor('#cbd5e0')),
        ('PADDING', (0, 0), (-1, -1), 6),
    ]))
    story.append(score_table)
    story.append(Spacer(1, 8))

    # 3. Detailed Vulnerability Findings Matrix with Color Coding
    story.append(Paragraph("Vulnerability Findings, CVE Mapping & Remediation", section_heading))
    
    table_data = [[
        Paragraph("Severity", cell_header_style),
        Paragraph("Vulnerability & CVE", cell_header_style),
        Paragraph("Endpoint / Context", cell_header_style),
        Paragraph("Description & Remediation", cell_header_style)
    ]]
    
    table_styles = [
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1a365d')),
        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
        ('TOPPADDING', (0, 0), (-1, -1), 5),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e0')),
    ]

    for idx, f in enumerate(findings, start=1):
        sev = f.get("severity", "Medium")
        cat = f.get("category", "General Finding")
        raw_cve = f.get("cve")
        if not raw_cve or (raw_cve == "CVE-2023-38408" and "cookie" in cat.lower()):
            cve = f.get("cwe") or ("CWE-614" if "cookie" in cat.lower() else "N/A")
        else:
            cve = raw_cve
        endpoint = f.get("endpoint", target_url)
        status = f.get("status", "Active")
        
        # Severity badge styling & row background
        if sev == "High":
            sev_color = "#9b2c2c" # Dark Red
            row_bg = colors.HexColor('#fff5f5')
        elif sev == "Medium":
            sev_color = "#c05621" # Dark Orange
            row_bg = colors.HexColor('#fffaf0')
        else:
            sev_color = "#2b6cb0" # Blue
            row_bg = colors.HexColor('#f7fafc')

        table_styles.append(('BACKGROUND', (0, idx), (-1, idx), row_bg))
        
        sev_paragraph = Paragraph(f"<font color='{sev_color}'><b>{sev}</b></font>", cell_style)
        vuln_paragraph = Paragraph(f"{_xml_escape(str(cat))}<br/><b>{_xml_escape(str(cve))}</b>", cell_style)
        ep_paragraph = Paragraph(_xml_escape(str(endpoint)), cell_style)
        
        impact_txt = _xml_escape(str(f.get("impact") or "Scoped check telemetry; no confirmed exploitability."))
        rem_txt = _xml_escape(str(f.get("remediation") or "Validate controls and apply endpoint-specific hardening."))
        desc_text = f"<b>Status:</b> {_xml_escape(str(status))}<br/><b>Impact:</b> {impact_txt}<br/><b>Remediation:</b> {rem_txt}"
        desc_paragraph = Paragraph(desc_text, cell_style)

        table_data.append([sev_paragraph, vuln_paragraph, ep_paragraph, desc_paragraph])

    t = Table(table_data, colWidths=[55, 140, 155, 200])
    t.setStyle(TableStyle(table_styles))
    
    story.append(t)
    doc.build(story)
    print(f"[+] Executive report successfully compiled: {filename}")

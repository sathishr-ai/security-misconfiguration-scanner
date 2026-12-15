"""PDF report generation with ReportLab (platypus).

All target-derived text is XML-escaped because ReportLab Paragraphs parse markup.
"""
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.shapes import Drawing
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer,
                                Table, TableStyle, Preformatted)

NAVY = colors.HexColor("#0a1b3d")
CYAN = colors.HexColor("#0891b2")
SEV_COLORS = {"Critical": "#b91c1c", "High": "#ea580c", "Medium": "#ca8a04",
              "Low": "#2563eb", "Informational": "#64748b"}
LEVEL_COLORS = {"Low": "#15803d", "Moderate": "#ca8a04", "High": "#ea580c", "Critical": "#b91c1c"}


def _e(value):
    return escape("" if value is None else str(value))


def _styles():
    ss = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("t", parent=ss["Title"], textColor=NAVY, fontSize=22, spaceAfter=4),
        "sub": ParagraphStyle("s", parent=ss["Normal"], textColor=colors.HexColor("#475569"), alignment=TA_CENTER),
        "h1": ParagraphStyle("h1", parent=ss["Heading1"], textColor=NAVY, fontSize=15, spaceBefore=12, spaceAfter=6),
        "h2": ParagraphStyle("h2", parent=ss["Heading2"], textColor=CYAN, fontSize=11.5, spaceBefore=8, spaceAfter=3),
        "body": ParagraphStyle("b", parent=ss["Normal"], fontSize=9, leading=12),
        "small": ParagraphStyle("sm", parent=ss["Normal"], fontSize=8, leading=10, textColor=colors.HexColor("#475569")),
        "cell": ParagraphStyle("c", parent=ss["Normal"], fontSize=8.5, leading=11),
        "code": ParagraphStyle("code", parent=ss["Code"], fontSize=7.5, leading=9.5,
                               backColor=colors.HexColor("#f1f5f9"), borderPadding=4),
    }


def _kv_table(rows, st, widths=(45 * mm, 125 * mm)):
    data = [[Paragraph(f"<b>{_e(k)}</b>", st["cell"]), Paragraph(_e(v), st["cell"])] for k, v in rows]
    t = Table(data, colWidths=widths)
    t.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
        ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    return t


def _footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(colors.HexColor("#64748b"))
    canvas.drawString(15 * mm, 9 * mm, "Security Misconfiguration Detection and Remediation System - authorized testing only")
    canvas.drawRightString(195 * mm, 9 * mm, f"Page {doc.page}")
    canvas.restoreState()


def _severity_chart(counts):
    d = Drawing(170 * mm, 55 * mm)
    chart = VerticalBarChart()
    chart.x, chart.y, chart.width, chart.height = 30, 20, 400, 100
    order = ["Critical", "High", "Medium", "Low", "Informational"]
    chart.data = [[counts.get(s, 0) for s in order]]
    chart.categoryAxis.categoryNames = order
    chart.categoryAxis.labels.fontSize = 8
    chart.valueAxis.valueMin = 0
    chart.valueAxis.valueMax = max(max(chart.data[0]), 1) + 1
    chart.valueAxis.valueStep = 1 if chart.valueAxis.valueMax <= 10 else None
    chart.valueAxis.labels.fontSize = 8
    chart.bars.strokeColor = None
    for i, s in enumerate(order):
        chart.bars[(0, i)].fillColor = colors.HexColor(SEV_COLORS[s])
    d.add(chart)
    return d


def generate_report(full, org_name=None):
    """Build the PDF for a scan dict from models.get_full_scan(); returns bytes."""
    st = _styles()
    scan, config, findings, risk = full["scan"], full["config"] or {}, full["findings"], full["risk"]
    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=15 * mm,
                            bottomMargin=16 * mm, title=f"Security Report - {scan['host']}",
                            author="Security Misconfiguration Detection System")
    s = []
    s.append(Paragraph("Security Misconfiguration Assessment Report", st["title"]))
    s.append(Paragraph("Website Configuration Analysis &bull; Misconfiguration Detection &bull; Risk Assessment", st["sub"]))
    if org_name:
        s.append(Spacer(1, 2 * mm))
        s.append(Paragraph(f"<b>Prepared For:</b> {_e(org_name)}", st["sub"]))
    s.append(Spacer(1, 8 * mm))

    # ---- website details
    conn = config.get("connectivity", {})
    primary = conn.get("primary", {})
    s.append(Paragraph("1. Website Details", st["h1"]))
    s.append(_kv_table([
        ("Target URL", scan["target_url"]), ("Host", scan["host"]),
        ("Scan ID", scan["id"]), ("Scan date/time (UTC)", scan["created_at"]),
        ("Authorization confirmed", f"Yes, at {scan['authorized_at']}" if scan["authorized"] else "No"),
        ("Final URL", primary.get("final_url")),
        ("HTTP status", f"{primary.get('status')} {primary.get('reason') or ''}".strip()),
        ("Avg response time", f"{conn.get('response_time', {}).get('avg_ms')} ms"),
        ("HTTP available", _yn(conn.get("http", {}).get("available"))),
        ("HTTPS available", _yn(conn.get("https", {}).get("available"))),
    ], st))

    ssl_info = config.get("ssl") or {}
    s.append(Paragraph("2. TLS Certificate", st["h1"]))
    if ssl_info.get("checked"):
        s.append(_kv_table([
            ("Trusted / valid", _yn(ssl_info.get("valid"))), ("Subject", ssl_info.get("subject")),
            ("Issuer", ssl_info.get("issuer")), ("Valid from", ssl_info.get("not_before")),
            ("Valid until", ssl_info.get("not_after")), ("Days remaining", ssl_info.get("days_remaining")),
            ("TLS version", ssl_info.get("tls_version")),
            ("Problems", ", ".join(ssl_info.get("problems") or []) or "none"),
        ], st))
    else:
        s.append(Paragraph(_e(ssl_info.get("error") or "No TLS inspection performed."), st["body"]))

    # ---- risk summary
    s.append(Paragraph("3. Risk Summary", st["h1"]))
    if risk:
        color = LEVEL_COLORS.get(risk["risk_level"], "#0f172a")
        s.append(Paragraph(
            f"Security score: <b>{risk['security_score']}/100</b> &nbsp;&nbsp; Risk level: "
            f"<font color='{color}'><b>{_e(risk['risk_level'])}</b></font> &nbsp;&nbsp; "
            f"Findings: <b>{risk['total']}</b> ({risk['confirmed']} confirmed, {risk['potential']} potential)", st["body"]))
        s.append(Spacer(1, 3 * mm))
        rows = [["Severity", "Count"]] + [[k, str(v)] for k, v in risk["counts"].items()]
        t = Table(rows, colWidths=[50 * mm, 25 * mm])
        style = [("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                 ("BACKGROUND", (0, 0), (-1, 0), NAVY), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                 ("FONTSIZE", (0, 0), (-1, -1), 9)]
        for i, sev in enumerate(risk["counts"], start=1):
            style.append(("TEXTCOLOR", (0, i), (0, i), colors.HexColor(SEV_COLORS[sev])))
        t.setStyle(TableStyle(style))
        s.append(t)
        s.append(Spacer(1, 3 * mm))
        s.append(_severity_chart(risk["counts"]))
        s.append(Paragraph("<b>Scoring method.</b> " + _e(risk.get("method")), st["small"]))
    else:
        s.append(Paragraph("Risk assessment has not been run for this scan.", st["body"]))

    # ---- findings
    s.append(PageBreak())
    s.append(Paragraph("4. Identified Security Weaknesses", st["h1"]))
    if not findings:
        s.append(Paragraph("No findings were recorded for this scan.", st["body"]))
    for i, f in enumerate(findings, start=1):
        col = SEV_COLORS.get(f["severity"], "#0f172a")
        block = [
            Paragraph(f"<font color='{col}'><b>[{_e(f['severity'])}]</b></font> {i}. <b>{_e(f['title'])}</b> "
                      f"<font size=8 color='#64748b'>({_e(f['confidence'])} &bull; {_e(f['category'])})</font>", st["h2"]),
            Paragraph(_e(f["description"]), st["body"]),
            Paragraph(f"<b>Affected:</b> {_e(f['affected'])}", st["body"]),
            Paragraph(f"<b>Evidence:</b> {_e(f['evidence'])}", st["body"]),
            Spacer(1, 2 * mm)]
        s.append(KeepTogether(block))

    # ---- remediation
    s.append(PageBreak())
    s.append(Paragraph("5. Remediation Recommendations (prioritised)", st["h1"]))
    rems = (risk or {}).get("remediations") or []
    if not rems:
        s.append(Paragraph("No remediation data available.", st["body"]))
    for r in rems:
        col = SEV_COLORS.get(r["severity"], "#0f172a")
        block = [
            Paragraph(f"<b>P{r['priority_rank']}</b> <font color='{col}'>[{_e(r['severity'])}]</font> "
                      f"{_e(r['finding_title'])} <font size=8 color='#64748b'>- {_e(r['affected'])}</font>", st["h2"]),
            Paragraph(f"<b>Why it is risky:</b> {_e(r['why_risky'])}", st["body"]),
            Paragraph(f"<b>Recommendation:</b> {_e(r['recommendation'])} (effort: {_e(r['effort'])})", st["body"]),
            Preformatted(r["config_example"][:900], st["code"]),
            Spacer(1, 3 * mm)]
        s.append(KeepTogether(block))

    s.append(Spacer(1, 6 * mm))
    s.append(Paragraph(
        "<b>Disclaimer.</b> This report covers only passive configuration checks and safe, read-only requests. "
        "Findings marked <i>Potential</i> are indicators that require manual verification. The scan must only be "
        "run against systems the user owns or is explicitly authorised to test.", st["small"]))
    doc.build(s, onFirstPage=_footer, onLaterPages=_footer)
    return buf.getvalue()


def _yn(value):
    return "Yes" if value else ("No" if value is not None else "Not tested")

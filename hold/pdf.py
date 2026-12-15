"""Build the evidence pack PDF: the page you give to a bank, a lawyer or the police."""
from __future__ import annotations

import json

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

VERDICT_COLOR = {"HOLD": colors.HexColor("#B42318"), "CHECK": colors.HexColor("#B54708"), "OK": colors.HexColor("#067647")}


def _esc(s) -> str:
    return (str(s) if s is not None else "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def build_pdf(report: dict, case_id: str, pdf_path: str, custody: list[dict] | None = None) -> str:
    styles = getSampleStyleSheet()
    small = ParagraphStyle("small", parent=styles["Normal"], fontSize=8, leading=10)
    body = ParagraphStyle("body", parent=styles["Normal"], fontSize=9.5, leading=13)
    mono = ParagraphStyle("mono", parent=styles["Normal"], fontName="Courier", fontSize=7.5, leading=10)
    h = ParagraphStyle("h", parent=styles["Heading2"], fontSize=12, leading=16, spaceBefore=8, spaceAfter=4)
    title = ParagraphStyle("title", parent=styles["Title"], fontSize=18, leading=22, alignment=0)

    doc = SimpleDocTemplate(pdf_path, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=16 * mm,
                            title="Hold evidence pack %s" % case_id, author="Hold")
    story = []
    story.append(Paragraph("HOLD - Email Fraud Evidence Pack", title))
    verdict = report.get("verdict", "")
    vcolor = VERDICT_COLOR.get(verdict, colors.grey)
    head = [
        [Paragraph("<b>Case</b>", body), Paragraph(_esc(case_id), body), Paragraph("<b>Verdict</b>", body),
         Paragraph('<font color="%s"><b>%s</b></font>' % (vcolor.hexval().replace("0x", "#"), _esc(verdict)), body)],
        [Paragraph("<b>Checked at (UTC)</b>", body), Paragraph(_esc(report.get("checked_at", "")), body), Paragraph("<b>Score</b>", body), Paragraph(_esc(report.get("score", "")), body)],
        [Paragraph("<b>Original file</b>", body), Paragraph(_esc(report.get("file") or "(pasted email)"), body), Paragraph("<b>Size</b>", body), Paragraph("%s bytes" % _esc(report.get("size", "")), body)],
    ]
    t = Table(head, colWidths=[30 * mm, 72 * mm, 22 * mm, 40 * mm])
    t.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#98A2B3")), ("INNERGRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#D0D5DD")), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story.append(t)
    story.append(Spacer(1, 6))
    story.append(Paragraph("<b>%s</b>" % _esc(report.get("headline", "")), body))
    for line in report.get("summary", []):
        story.append(Paragraph(_esc(line), body))

    story.append(Paragraph("Evidence integrity", h))
    story.append(Paragraph("SHA-256 of the original email as received: <b>%s</b>" % _esc(report.get("sha256", "")), mono))
    story.append(Spacer(1, 4))
    story.append(Paragraph("Any change to the original email, even one character, changes this hash. The original file is kept unmodified with the case record as original.eml.", small))

    story.append(Paragraph("Findings", h))
    findings = report.get("findings", [])
    if not findings:
        story.append(Paragraph("No red flags were found in the checks that ran.", body))
    else:
        rows = [[Paragraph("<b>#</b>", small), Paragraph("<b>Level</b>", small), Paragraph("<b>Finding</b>", small), Paragraph("<b>What was seen</b>", small), Paragraph("<b>What to do</b>", small)]]
        for i, f in enumerate(findings, 1):
            rows.append([Paragraph(str(i), small), Paragraph(_esc(f.get("severity", "").upper()), small), Paragraph(_esc(f.get("title", "")), small), Paragraph(_esc(f.get("detail", "")), small), Paragraph(_esc(f.get("advice", "")), small)])
        ft = Table(rows, colWidths=[7 * mm, 16 * mm, 42 * mm, 58 * mm, 41 * mm], repeatRows=1)
        ft.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#D0D5DD")), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F2F4F7")), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        story.append(ft)

    story.append(Paragraph("Message as received", h))
    e = report.get("email", {})
    pairs = [
        ("From", "%s <%s>" % (e.get("from_name", ""), e.get("from_addr", ""))),
        ("Reply-To", e.get("reply_to_addr", "") or "-"),
        ("Return-Path", e.get("return_path", "") or "-"),
        ("To", e.get("to", "")),
        ("Subject", e.get("subject", "")),
        ("Date", e.get("date", "")),
        ("Message-ID", e.get("message_id", "")),
        ("Sender IP", e.get("sender_ip", "") or "-"),
    ]
    rows = [[Paragraph("<b>%s</b>" % k, small), Paragraph(_esc(v), small)] for k, v in pairs]
    mt = Table(rows, colWidths=[30 * mm, 134 * mm])
    mt.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#D0D5DD")), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story.append(mt)

    story.append(Paragraph("Email authentication", h))
    auth = report.get("auth", {})
    spf = auth.get("spf", {}) or {}
    dk = auth.get("dkim", {}) or {}
    dm = auth.get("dmarc", {}) or {}
    arows = [
        [Paragraph("<b>Check</b>", small), Paragraph("<b>Result</b>", small), Paragraph("<b>Detail</b>", small)],
        [Paragraph("SPF", small), Paragraph(_esc(spf.get("result", "-")), small), Paragraph(_esc("IP %s | %s | %s" % (spf.get("checked_ip", ""), spf.get("record", "") or "no record", spf.get("detail", ""))), small)],
        [Paragraph("DKIM", small), Paragraph(_esc(dk.get("status", "-")), small), Paragraph(_esc("%s | %s" % (dk.get("detail", ""), ("d=" + dk.get("domain", "")) if dk.get("domain") else "")), small)],
        [Paragraph("DMARC", small), Paragraph("pass" if dm.get("pass") else ("fail" if dm.get("found") else "none"), small), Paragraph(_esc("%s | %s" % (dm.get("detail", ""), dm.get("record", ""))), small)],
    ]
    at = Table(arows, colWidths=[18 * mm, 22 * mm, 124 * mm])
    at.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#D0D5DD")), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F2F4F7")), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story.append(at)
    if auth.get("auth_results_raw"):
        story.append(Spacer(1, 3))
        story.append(Paragraph("Recorded by the receiving mail server: " + _esc(auth.get("auth_results_raw", "")[:500]), small))

    story.append(Paragraph("Chain of custody", h))
    entries = custody or []
    crows = [[Paragraph("<b>#</b>", small), Paragraph("<b>Time (UTC)</b>", small), Paragraph("<b>Action</b>", small), Paragraph("<b>Detail</b>", small), Paragraph("<b>Entry hash (SHA-256)</b>", small)]]
    for ent in entries:
        crows.append([Paragraph(str(ent.get("seq", "")), small), Paragraph(_esc(ent.get("time", "")), small), Paragraph(_esc(ent.get("action", "")), small), Paragraph(_esc(ent.get("detail", "")), small), Paragraph(_esc(ent.get("hash", ""))[:24] + "...", mono)])
    ct = Table(crows, colWidths=[7 * mm, 30 * mm, 30 * mm, 45 * mm, 52 * mm])
    ct.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#D0D5DD")), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F2F4F7")), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story.append(ct)
    story.append(Spacer(1, 3))
    story.append(Paragraph("Each entry carries the hash of the entry before it. Edit any entry and every hash after it stops matching. Full hashes are in the custody log stored with the case.", small))

    if report.get("body_excerpt"):
        story.append(Paragraph("Body text (first 1500 characters)", h))
        story.append(Paragraph(_esc(report["body_excerpt"]).replace("\n", "<br/>"), small))

    story.append(Spacer(1, 10))
    story.append(Paragraph("Made with Hold. Automated checks are evidence to support a decision, not a legal finding. Keep the original email file with this report.", small))

    def _footer(canv, d):
        canv.saveState()
        canv.setFont("Helvetica", 7)
        canv.setFillColor(colors.HexColor("#667085"))
        canv.drawString(18 * mm, 10 * mm, "%s - Hold evidence pack - SHA-256 %s" % (case_id, (report.get("sha256", "") or "")[:16]))
        canv.drawRightString(A4[0] - 18 * mm, 10 * mm, "Page %d" % d.page)
        canv.restoreState()

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return pdf_path

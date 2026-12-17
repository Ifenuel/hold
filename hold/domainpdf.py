"""Build the Hold domain security report PDF."""
from __future__ import annotations

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .brand import (AMBER, AMBER_DARK, DIM, INK, INK_SOFT, LINE, LINE_SOFT, MUTED, PANEL, PANEL_WARM, WHITE,
                    canvas_maker, clean_table, draw_header, esc, panel, section_head, styles)
from .pdf import _findings_table, _verdict_hero

CONTENT_WIDTH = A4[0] - 36 * mm


def _meta_table(report: dict) -> Table:
    s = styles()
    tls = report.get("tls") or {}
    rows = [
        [Paragraph("DOMAIN", s["kv_label"]), Paragraph(esc(report.get("domain", "")), s["kv_value_bold"]),
         Paragraph("CHECKED (UTC)", s["kv_label"]), Paragraph(esc(report.get("checked_at", "")), s["kv_value"])],
        [Paragraph("DKIM SELECTOR", s["kv_label"]), Paragraph(esc(report.get("selector") or "not given"), s["kv_value"]),
         Paragraph("CERTIFICATE", s["kv_label"]),
         Paragraph(esc(("valid for %s days" % tls.get("days_left")) if tls.get("ok") else (tls.get("error") or "not checked")), s["kv_value"])],
    ]
    t = Table(rows, colWidths=[28 * mm, 60 * mm, 28 * mm, 58 * mm])
    t.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEABOVE", (0, 0), (-1, 0), 0.6, INK),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE),
        ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ]))
    return t


def _checks_table(checks: list[dict]) -> Table:
    s = styles()
    rows = [[Paragraph("CHECK", s["th"]), Paragraph("RESULT", s["th"]), Paragraph("WHAT WAS SEEN", s["th"]),
             Paragraph("RECORD", s["th"])]]
    for c in checks:
        rows.append([
            Paragraph(esc(c.get("label", "")), s["td_bold"]),
            Paragraph(esc(c.get("status", "").upper()), s["td_small"]),
            Paragraph(esc("%s. %s" % (c.get("headline", ""), c.get("detail", ""))), s["td_small"]),
            Paragraph(esc(c.get("record", "") or "-"), s["mono_small"]),
        ])
    return clean_table(rows, [24 * mm, 18 * mm, 70 * mm, 62 * mm])


def build_domain_pdf(report: dict, pdf_path) -> str:
    s = styles()
    doc = SimpleDocTemplate(
        pdf_path, pagesize=A4,
        leftMargin=18 * mm, rightMargin=18 * mm, topMargin=46 * mm, bottomMargin=24 * mm,
        title="Hold domain security report %s" % report.get("domain", ""), author="Hold",
        subject="Domain security report for %s" % report.get("domain", ""), creator="Hold",
    )
    story = []
    story += section_head("01", "Decision summary")
    story.append(_verdict_hero(report))
    story.append(Spacer(1, 8))
    story.append(_meta_table(report))
    story.append(Spacer(1, 11))

    story += section_head("02", "Findings")
    findings = report.get("findings") or []
    if findings:
        story.append(_findings_table(findings))
    else:
        story.append(panel([Paragraph("No security gaps were found in the checks that ran.", s["body"])],
                           background=PANEL, accent=AMBER_DARK, padding=10))
    story.append(Spacer(1, 11))

    story += section_head("03", "Domain checks")
    story.append(_checks_table(report.get("checks") or []))
    story.append(Spacer(1, 11))

    tls = report.get("tls") or {}
    headers = report.get("headers") or {}
    story += section_head("04", "Certificate and response headers")
    rows = [
        ("TLS result", "Valid" if tls.get("ok") else (tls.get("error") or "Not checked")),
        ("Certificate issuer", tls.get("issuer") or "-"),
        ("Certificate subject", tls.get("subject") or "-"),
        ("Valid from", tls.get("not_before") or "-"),
        ("Valid until", tls.get("not_after") or "-"),
        ("TLS protocol", tls.get("protocol") or "-"),
        ("Web address", headers.get("url") or "-"),
        ("HTTP status", str(headers.get("status") or "-")),
    ]
    table_rows = [[Paragraph(esc(k).upper(), s["kv_label"]), Paragraph(esc(v), s["td_small"])] for k, v in rows]
    t = Table(table_rows, colWidths=[34 * mm, CONTENT_WIDTH - 34 * mm])
    t.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE_SOFT),
        ("BOX", (0, 0), (-1, -1), 0.5, LINE),
    ]))
    story.append(t)
    story.append(Spacer(1, 11))

    notice = [
        Paragraph("<b>How to use this report</b>", s["body_small"]),
        Spacer(1, 2),
        Paragraph("This report reads public DNS only and one public HTTPS page. It does not scan ports, "
                  "send forms or change anything on your domain. Fix the high findings first, then run the check again.", s["small"]),
    ]
    story.append(panel(notice, background=PANEL_WARM, accent=AMBER, padding=9))

    def _header(canv, d):
        draw_header(canv, d, "Domain security", report.get("domain", ""), subtitle="DOMAIN SECURITY REPORT")

    doc.build(story, onFirstPage=_header, onLaterPages=_header,
              canvasmaker=canvas_maker(report.get("domain", ""), "Domain security"))
    return pdf_path

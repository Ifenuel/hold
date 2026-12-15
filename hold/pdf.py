"""Build the evidence pack PDF: the document a client hands to a bank, lawyer or police."""
from __future__ import annotations

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.platypus import KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .brand import (AMBER, AMBER_DARK, DIM, INK, INK_SOFT, LINE, LINE_SOFT, MUTED, PANEL, PANEL_WARM, WHITE,
                    VERDICT_COLOR, VERDICT_TINT, SEVERITY_COLOR, canvas_maker, clean_table, draw_header, esc, panel,
                    section_head, style, styles)

CONTENT_WIDTH = A4[0] - 36 * mm


def _verdict_hero(report: dict) -> Table:
    s = styles()
    verdict = str(report.get("verdict", "") or "").upper()
    vcolor = VERDICT_COLOR.get(verdict, MUTED)
    vtint = VERDICT_TINT.get(verdict, PANEL)
    headline = report.get("headline", "") or ""
    summary = report.get("summary", []) or []

    left = [
        Paragraph("VERDICT", s["label"]),
        Spacer(1, 2),
        Paragraph('<font color="%s">%s</font>' % (vcolor.hexval().replace("0x", "#"), esc(verdict or "-")), s["big_verdict"]),
        Spacer(1, 7),
        Paragraph("RISK SCORE", s["label"]),
        Spacer(1, 1),
        Paragraph("<b>%s</b> <font color='#5C6776'>/ 100</font>" % esc(report.get("score", "-")),
                  s["headline"]),
    ]
    right = [Paragraph(esc(headline), s["headline"]), Spacer(1, 5)]
    if summary:
        for line in summary:
            right.append(Paragraph(
                '<font color="#%s">•</font>&nbsp;&nbsp;%s' % (AMBER_DARK.hexval().replace("0x", ""), esc(line)),
                s["body_small"]))
            right.append(Spacer(1, 2.5))
    else:
        right.append(Paragraph("The checks finished and the result is shown on the left.", s["body_small"]))

    t = Table([[left, right]], colWidths=[45 * mm, CONTENT_WIDTH - 45 * mm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, 0), vtint),
        ("BACKGROUND", (1, 0), (1, 0), WHITE),
        ("BOX", (0, 0), (-1, -1), 0.6, LINE),
        ("LINEBEFORE", (0, 0), (0, 0), 3.0, vcolor),
        ("LINEBEFORE", (1, 0), (1, 0), 0.6, LINE),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (0, 0), 12),
        ("RIGHTPADDING", (0, 0), (0, 0), 9),
        ("LEFTPADDING", (1, 0), (1, 0), 13),
        ("RIGHTPADDING", (1, 0), (1, 0), 12),
        ("TOPPADDING", (0, 0), (-1, -1), 12),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
    ]))
    return t


def _meta_strip(report: dict, case_id: str) -> Table:
    s = styles()
    size = report.get("size")
    size_txt = ("%s bytes" % size) if size not in (None, "") else "-"
    file_txt = report.get("file") or "(pasted email)"
    rows = [
        [Paragraph("CASE ID", s["kv_label"]), Paragraph(esc(case_id), s["kv_value_bold"]),
         Paragraph("CHECKED (UTC)", s["kv_label"]), Paragraph(esc(report.get("checked_at", "-") or "-"), s["kv_value"])],
        [Paragraph("ORIGINAL FILE", s["kv_label"]), Paragraph(esc(file_txt), s["kv_value"]),
         Paragraph("SIZE", s["kv_label"]), Paragraph(esc(size_txt), s["kv_value"])],
    ]
    widths = [22 * mm, 65 * mm, 22 * mm, 65 * mm]
    t = Table(rows, colWidths=widths)
    t.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEABOVE", (0, 0), (-1, 0), 0.6, INK),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ]))
    return t


def _findings_table(findings: list[dict]) -> Table:
    s = styles()
    head = [
        Paragraph("#", s["th"]), Paragraph("LEVEL", s["th"]), Paragraph("FINDING", s["th"]),
        Paragraph("WHAT WAS SEEN", s["th"]), Paragraph("WHAT TO DO", s["th"]),
    ]
    rows = [head]
    for i, f in enumerate(findings, 1):
        sev = str(f.get("severity", "") or "").lower()
        scol = SEVERITY_COLOR.get(sev, MUTED).hexval().replace("0x", "#")
        rows.append([
            Paragraph(str(i), s["td_muted"]),
            Paragraph('<font color="%s"><b>%s</b></font>' % (scol, esc(sev.upper())), s["td_small"]),
            Paragraph(esc(f.get("title", "")), s["td_bold"]),
            Paragraph(esc(f.get("detail", "")), s["td"]),
            Paragraph(esc(f.get("advice", "")), s["td"]),
        ])
    return clean_table(rows, [7 * mm, 16 * mm, 37 * mm, 66 * mm, 48 * mm])


def _email_grid(e: dict) -> Table:
    s = styles()
    pairs = [
        ("FROM", "%s <%s>" % (e.get("from_name", "") or "", e.get("from_addr", "") or "")),
        ("REPLY-TO", e.get("reply_to_addr", "") or "-"),
        ("RETURN-PATH", e.get("return_path", "") or "-"),
        ("TO", e.get("to", "") or "-"),
        ("SUBJECT", e.get("subject", "") or "-"),
        ("DATE", e.get("date", "") or "-"),
        ("MESSAGE-ID", e.get("message_id", "") or "-"),
        ("SENDER IP", e.get("sender_ip", "") or "-"),
    ]
    val_style = style("email_val", fontSize=7.0, leading=9.4, textColor=INK_SOFT, splitLongWords=1)
    rows = []
    for i in range(0, len(pairs), 2):
        row = []
        for k, v in pairs[i:i + 2]:
            row.append(Paragraph(k, s["kv_label"]))
            row.append(Paragraph(esc(v), val_style))
        rows.append(row)
    widths = [22 * mm, 65 * mm, 22 * mm, 65 * mm]
    t = Table(rows, colWidths=widths)
    cmds = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("BOX", (0, 0), (-1, -1), 0.5, LINE),
        ("INNERGRID", (0, 0), (-1, -1), 0.35, LINE_SOFT),
    ]
    for i in range(len(rows)):
        if i % 2 == 1:
            cmds.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#F8FAFC")))
    t.setStyle(TableStyle(cmds))
    return t


def _kv_table(pairs: list[tuple[str, str]]) -> Table:
    s = styles()
    rows = [[Paragraph(esc(k).upper(), s["kv_label"]), Paragraph(esc(v if v not in (None, "") else "-"), s["td_small"])] for k, v in pairs]
    t = Table(rows, colWidths=[32 * mm, CONTENT_WIDTH - 32 * mm])
    cmds = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE_SOFT),
        ("BOX", (0, 0), (-1, -1), 0.5, LINE),
        ("LINEABOVE", (0, 0), (-1, 0), 0.5, LINE),
    ]
    for i in range(len(rows)):
        if i % 2 == 1:
            cmds.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#F8FAFC")))
    t.setStyle(TableStyle(cmds))
    return t


def build_pdf(report: dict, case_id: str, pdf_path, custody: list[dict] | None = None) -> str:
    s = styles()
    doc = SimpleDocTemplate(
        pdf_path, pagesize=A4,
        leftMargin=18 * mm, rightMargin=18 * mm, topMargin=46 * mm, bottomMargin=24 * mm,
        title="Hold evidence pack %s" % case_id, author="Hold",
        subject="Email fraud evidence pack for case %s" % case_id, creator="Hold",
    )
    story = []

    # 01 Summary -------------------------------------------------------------
    story += section_head("01", "Decision summary")
    story.append(_verdict_hero(report))
    story.append(Spacer(1, 8))
    story.append(_meta_strip(report, case_id))
    story.append(Spacer(1, 11))

    # 02 Evidence integrity --------------------------------------------------
    story += section_head("02", "Evidence integrity")
    sha = report.get("sha256", "") or ""
    integrity = [
        Paragraph("SHA-256 FINGERPRINT OF THE ORIGINAL EMAIL", s["label"]),
        Spacer(1, 3),
        Paragraph(esc(sha), s["mono"]),
        Spacer(1, 5),
        Paragraph("Any change to the original email, even one character, changes this hash. Hold keeps the original file "
                  "unmodified with the case record as original.eml. Keep that file with this report.", s["small"]),
    ]
    story.append(panel(integrity, background=PANEL, accent=AMBER_DARK, padding=10))
    story.append(Spacer(1, 11))

    # 03 Findings ------------------------------------------------------------
    findings = report.get("findings", []) or []
    story += section_head("03", "Findings")
    if not findings:
        story.append(panel([Paragraph("No red flags were found in the checks that ran.", s["body"])],
                           background=PANEL, accent=VERDICT_COLOR.get(str(report.get("verdict", "")).upper(), MUTED), padding=10))
    else:
        counts: dict[str, int] = {}
        for f in findings:
            key = str(f.get("severity", "") or "info").lower()
            counts[key] = counts.get(key, 0) + 1
        parts = []
        for key in ("high", "medium", "low"):
            if counts.get(key):
                parts.append('<font color="%s"><b>%d %s</b></font>' % (SEVERITY_COLOR.get(key, MUTED).hexval().replace("0x", "#"), counts[key], key))
        for key, val in counts.items():
            if key not in ("high", "medium", "low"):
                parts.append("%d %s" % (val, esc(key)))
        if parts:
            story.append(Paragraph("&nbsp;&nbsp;·&nbsp;&nbsp;".join(parts), s["small"]))
            story.append(Spacer(1, 5))
        story.append(_findings_table(findings))
    story.append(Spacer(1, 11))

    # 04 Email as received ---------------------------------------------------
    e = report.get("email", {}) or {}
    story += section_head("04", "Message as received")
    story.append(_email_grid(e))
    story.append(Spacer(1, 11))

    # 05 Authentication ------------------------------------------------------
    auth_head = section_head("05", "Email authentication")
    auth = report.get("auth", {}) or {}
    spf = auth.get("spf", {}) or {}
    dk = auth.get("dkim", {}) or {}
    dm = auth.get("dmarc", {}) or {}
    arows = [
        [Paragraph("CHECK", s["th"]), Paragraph("RESULT", s["th"]), Paragraph("DETAIL", s["th"])],
        [Paragraph("<b>SPF</b>", s["td"]), Paragraph(esc(spf.get("result", "-") or "-"), s["td_bold"]),
         Paragraph(esc("IP %s | %s | %s" % (spf.get("checked_ip", "") or "-", spf.get("record", "") or "no record", spf.get("detail", "") or "")), s["td_small"])],
        [Paragraph("<b>DKIM</b>", s["td"]), Paragraph(esc(dk.get("status", "-") or "-"), s["td_bold"]),
         Paragraph(esc("%s | %s" % (dk.get("detail", "") or "-", ("d=" + dk.get("domain", "")) if dk.get("domain") else "")), s["td_small"])],
        [Paragraph("<b>DMARC</b>", s["td"]),
         Paragraph(esc("pass" if dm.get("pass") else ("fail" if dm.get("found") else "none")), s["td_bold"]),
         Paragraph(esc("%s | %s" % (dm.get("detail", "") or "-", dm.get("record", "") or "")), s["td_small"])],
    ]
    auth_story = auth_head + [clean_table(arows, [22 * mm, 25 * mm, 127 * mm])]
    if auth.get("auth_results_raw"):
        auth_story.append(Spacer(1, 5))
        auth_story.append(Paragraph("Recorded by the receiving mail server: " + esc(auth.get("auth_results_raw", "")[:500]), s["small"]))
    story.append(KeepTogether(auth_story))
    story.append(Spacer(1, 11))

    # 06 Chain of custody ----------------------------------------------------
    story += section_head("06", "Chain of custody")
    entries = custody or []
    crows = [[Paragraph("#", s["th"]), Paragraph("TIME (UTC)", s["th"]), Paragraph("ACTION", s["th"]),
              Paragraph("DETAIL", s["th"]), Paragraph("ENTRY HASH (SHA-256)", s["th"])]]
    for ent in entries:
        h = str(ent.get("hash", "") or "")
        crows.append([
            Paragraph(str(ent.get("seq", "")), s["td_small"]),
            Paragraph(esc(ent.get("time", "")), s["mono_small"]),
            Paragraph(esc(ent.get("action", "")), s["td_bold"]),
            Paragraph(esc(ent.get("detail", "")), s["td_small"]),
            Paragraph(esc(h[:18] + ("..." if len(h) > 18 else "")), s["mono_small"]),
        ])
    if len(crows) == 1:
        crows.append([Paragraph("-", s["td_small"]), Paragraph("-", s["td_small"]), Paragraph("No entries", s["td_small"]),
                      Paragraph("No custody entries are stored for this case.", s["td_small"]), Paragraph("-", s["td_small"])])
    story.append(clean_table(crows, [8 * mm, 27 * mm, 28 * mm, 51 * mm, 60 * mm]))
    story.append(Spacer(1, 5))
    story.append(Paragraph("Each entry carries the hash of the entry before it. Edit any entry and every hash after it stops "
                           "matching. Full hashes are in the custody log stored with the case.", s["small"]))
    story.append(Spacer(1, 11))

    # Document notice --------------------------------------------------------
    notice = [
        Paragraph("<b>How to use this pack</b>", s["body_small"]),
        Spacer(1, 2),
        Paragraph("Give this report with the original email file to your bank, lawyer or the police. Automated checks "
                  "are evidence to support a decision, not a legal finding. Hold does not freeze accounts or recover funds.", s["small"]),
    ]
    notice_panel = panel(notice, background=PANEL_WARM, accent=AMBER, padding=9)

    # 07 Body excerpt --------------------------------------------------------
    if report.get("body_excerpt"):
        body_story = section_head("07", "Body text")
        body_story.append(Paragraph("First 1,500 characters of the email body, as received.", s["small"]))
        body_story.append(Spacer(1, 5))
        body_txt = esc(report["body_excerpt"]).replace("\r\n", "\n").replace("\r", "\n")
        body_txt = body_txt.replace("\n", "<br/>")
        excerpt_style = style("body_excerpt", fontSize=7.6, leading=10.0, textColor=INK_SOFT,
                              backColor=PANEL, borderColor=LINE, borderWidth=0.5, borderPadding=8)
        body_story.append(Paragraph(body_txt, excerpt_style))
        body_story.append(Spacer(1, 9))
        body_story.append(notice_panel)
        story.extend(body_story)
    else:
        story.append(notice_panel)

    def _header(canv, d):
        draw_header(canv, d, "Evidence pack", "Case %s" % case_id)

    doc.build(story, onFirstPage=_header, onLaterPages=_header, canvasmaker=canvas_maker("Case %s" % case_id, "Confidential"))
    return pdf_path

"""Bank recall letter: a formal one-page PDF built from a checked email case."""
from __future__ import annotations

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .brand import (AMBER, AMBER_DARK, INK, LINE, LINE_SOFT, MUTED, PANEL, PANEL_WARM, VERDICT_COLOR, canvas_maker,
                    draw_header, esc, panel, section_head, styles)

CONTENT_WIDTH = A4[0] - 36 * mm
BLANK = "____________________________"


def _details_table(report: dict) -> Table:
    s = styles()
    pays = report.get("payments") or {}
    if not isinstance(pays, dict):
        pays = {}
    accts = pays.get("accounts") or []
    if not isinstance(accts, list):
        accts = []
    a = accts[0] if accts and isinstance(accts[0], dict) else {}
    amounts = pays.get("amounts") or []
    if not isinstance(amounts, list):
        amounts = []
    seen_amounts = []
    for x in amounts:
        txt = x.get("text", "") if isinstance(x, dict) else str(x)
        if txt and txt not in seen_amounts:
            seen_amounts.append(txt)
    amount_txt = ", ".join(seen_amounts[:3]) or "-"
    em = report.get("email") or {}
    if not isinstance(em, dict):
        em = {}
    verdict = str(report.get("verdict", "") or "").upper()
    vcol = VERDICT_COLOR.get(verdict, MUTED).hexval().replace("0x", "#")
    rows = [
        ("Case ID", esc(report.get("case_id", "") or "-")),
        ("Hold verdict", '<font color="%s"><b>%s</b></font> &nbsp;·&nbsp; score %s / 100' % (vcol, esc(verdict or "-"), esc(report.get("score", "-")))),
        ("Checked (UTC)", esc(report.get("checked_at", "") or "-")),
        ("Sender", esc("%s <%s>" % (em.get("from_name", "") or "", em.get("from_addr", "") or ""))),
        ("Email subject", esc(em.get("subject", "") or "-")),
        ("Date on email", esc(em.get("date", "") or "-")),
        ("Beneficiary account", esc("%s — %s" % (a.get("account", "") or "not found in email", a.get("bank", "") or "bank not named"))),
        ("Amount requested", esc(amount_txt)),
    ]
    data = [[Paragraph(k.upper(), s["kv_label"]), Paragraph(v, s["td_small"])] for k, v in rows]
    t = Table(data, colWidths=[38 * mm, CONTENT_WIDTH - 38 * mm])
    cmds = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("BOX", (0, 0), (-1, -1), 0.5, LINE),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE_SOFT),
    ]
    for i in range(len(data)):
        if i % 2 == 1:
            cmds.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#F8FAFC")))
    t.setStyle(TableStyle(cmds))
    return t


def build_recall_letter(report: dict, path) -> str:
    s = styles()
    case_id = report.get("case_id", "") or "-"
    doc = SimpleDocTemplate(
        path, pagesize=A4,
        leftMargin=18 * mm, rightMargin=18 * mm, topMargin=44 * mm, bottomMargin=23 * mm,
        title="Hold bank recall request %s" % case_id, author="Hold",
        subject="Request to freeze a beneficiary account and recall a fraudulent transfer",
        creator="Hold",
    )
    story = []

    # Date and addressee block
    date_row = Table([[Paragraph("Date:&nbsp;&nbsp;____ / ____ / ________", s["body_small"]),
                       Paragraph("Case reference:&nbsp;&nbsp;<b>%s</b>" % esc(case_id), s["body_small"])]],
                     colWidths=[CONTENT_WIDTH / 2, CONTENT_WIDTH / 2])
    date_row.setStyle(TableStyle([("ALIGN", (1, 0), (1, 0), "RIGHT"), ("LEFTPADDING", (0, 0), (-1, -1), 0),
                                  ("RIGHTPADDING", (0, 0), (-1, -1), 0), ("TOPPADDING", (0, 0), (-1, -1), 0),
                                  ("BOTTOMPADDING", (0, 0), (-1, -1), 0)]))
    story.append(date_row)
    story.append(Spacer(1, 9))

    addr = [
        Paragraph("TO", s["label"]),
        Paragraph("<b>The Fraud / Dispute Desk</b>", s["body"]),
        Paragraph("Bank:&nbsp;&nbsp;____________________________________________", s["body_small"]),
        Paragraph("Branch / address:&nbsp;&nbsp;______________________________________", s["body_small"]),
    ]
    story.append(panel(addr, background=PANEL, padding=9))
    story.append(Spacer(1, 10))

    story += section_head("01", "Request to recall a fraudulent transfer")
    story.append(Paragraph(
        "I am the account holder named below. I ask you to <b>freeze the beneficiary account named in this letter</b> "
        "and start a recall of my transfer. I sent the money after I received the email described in the attached "
        "Hold evidence pack. I believe that email is fraudulent.", s["body"]))
    story.append(Spacer(1, 8))

    story.append(_details_table(report))
    story.append(Spacer(1, 4))
    story.append(Paragraph(
        'Original email SHA-256: <font name="PlexMono" size="6.4">%s</font>' % esc(report.get("sha256", "") or "-"),
        s["small"]))
    story.append(Spacer(1, 11))

    story += section_head("02", "Why I believe the email is fraudulent")
    findings = report.get("findings") or []
    if not isinstance(findings, list):
        findings = []
    if findings:
        for f in findings[:5]:
            if not isinstance(f, dict):
                f = {"title": str(f)}
            title = esc(f.get("title", "") or "Finding")
            detail = esc(f.get("detail", "") or "")
            story.append(Paragraph('<font color="%s">•</font>&nbsp;&nbsp;<b>%s</b>%s' % (
                AMBER_DARK.hexval().replace("0x", "#"), title, (" — " + detail) if detail else ""), s["body_small"]))
            story.append(Spacer(1, 2.5))
        if len(findings) > 5:
            story.append(Paragraph("The attached evidence pack lists all %d findings." % len(findings), s["small"]))
    else:
        story.append(Paragraph("No red flags were found by the automated checks. The full evidence pack is attached for review.", s["body_small"]))
    story.append(Spacer(1, 9))

    attach = [
        Paragraph("<b>Attached</b>", s["body_small"]),
        Spacer(1, 2),
        Paragraph("• Hold evidence pack (PDF and JSON) with the full findings, email headers and authentication results<br/>"
                  "• Original email file, its SHA-256 hash and the hash-chained custody log", s["small"]),
    ]
    story.append(panel(attach, background=PANEL_WARM, accent=AMBER, padding=8))
    story.append(Spacer(1, 9))

    story.append(Paragraph(
        "Please confirm in writing that the beneficiary account is frozen and tell me what else you need. "
        "You can reach me on the phone number or email below.", s["body"]))
    story.append(Spacer(1, 8))
    story.append(Paragraph("Yours faithfully,", s["body"]))
    story.append(Spacer(1, 16))

    sig = Table([
        [Paragraph("Signature:&nbsp;&nbsp;__________________________", s["body_small"]),
         Paragraph("Date:&nbsp;&nbsp;________________", s["body_small"])],
        [Paragraph("Account holder name:&nbsp;&nbsp;__________________________", s["body_small"]), ""],
        [Paragraph("Phone:&nbsp;&nbsp;____________________", s["body_small"]),
         Paragraph("Email:&nbsp;&nbsp;__________________________", s["body_small"])],
        [Paragraph("Account number (last 4):&nbsp;&nbsp;________", s["body_small"]),
         Paragraph("Bank:&nbsp;&nbsp;____________________", s["body_small"])],
    ], colWidths=[CONTENT_WIDTH * 0.54, CONTENT_WIDTH * 0.46])
    sig.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("SPAN", (0, 1), (1, 1)),
    ]))
    story.append(sig)

    def _header(canv, d):
        draw_header(canv, d, "Bank recall request", "Case %s" % case_id)

    doc.build(story, onFirstPage=_header, onLaterPages=_header,
              canvasmaker=canvas_maker("Case %s" % case_id, "Bank recall request"))
    return path

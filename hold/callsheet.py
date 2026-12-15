"""Supplier call sheet: a one-page PDF a staff member fills in while ringing the supplier on the saved number."""
from __future__ import annotations

import io
from datetime import datetime, timezone

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.platypus import HRFlowable, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .brand import (AMBER, AMBER_DARK, INK, INK_SOFT, LINE, LINE_SOFT, MUTED, PANEL, PANEL_WARM, SANS_SEMI, VERDICT_COLOR, WHITE,
                    canvas_maker, clean_table, draw_header, esc, panel, style, styles)

OUTCOMES = {
    "confirmed": "They confirmed the bank change",
    "no_change": "They sent no request. Treat the email as fraud",
    "not_reached": "I could not reach them. Do not pay yet",
    "unsure": "I am not sure. Escalate to the owner",
}

CONTENT_WIDTH = A4[0] - 36 * mm


def _info_table(supplier: dict) -> Table:
    s = styles()
    phone = supplier.get("phone") or "MISSING - add the number you already know before calling"
    phone_color = VERDICT_COLOR["HOLD"].hexval().replace("0x", "#") if not supplier.get("phone") else None
    phone_txt = '<font color="%s"><b>%s</b></font>' % (phone_color, esc(phone)) if phone_color else esc(phone)
    rows = [
        ("SUPPLIER", esc(supplier.get("name", "") or "-")),
        ("PHONE ON FILE", phone_txt),
        ("DOMAIN", esc(supplier.get("domain") or "-")),
        ("CONTACT EMAIL", esc(supplier.get("email") or "-")),
        ("BANK ACCOUNT ON FILE", esc(((supplier.get("bank") or "") + " " + (supplier.get("account") or "")).strip() or "-")),
    ]
    data = [[Paragraph(k, s["kv_label"]), Paragraph(v, s["td_bold"] if k != "PHONE ON FILE" else s["body_small"])] for k, v in rows]
    t = Table(data, colWidths=[38 * mm, CONTENT_WIDTH - 38 * mm])
    cmds = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 8), ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("BOX", (0, 0), (-1, -1), 0.5, LINE), ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE_SOFT),
    ]
    for i in range(len(data)):
        if i % 2 == 1:
            cmds.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#F8FAFC")))
    t.setStyle(TableStyle(cmds))
    return t


def _sec(num: str, title: str) -> list:
    p = Paragraph(
        '<font name="%s" size="7.5" color="#%s">%s</font>&nbsp;&nbsp;%s'
        % ("PlexMono", AMBER_DARK.hexval().replace("0x", ""), esc(num), esc(title)),
        style("cs_section", fontName=SANS_SEMI, fontSize=10.4, leading=13.2, textColor=INK),
    )
    return [p, HRFlowable(width="100%", thickness=0.6, color=LINE, spaceBefore=1, spaceAfter=5)]


def _bullets(items: list[str], bullet_color=AMBER_DARK) -> list:
    st = style("cs_bullet", fontSize=7.9, leading=10.3, textColor=INK_SOFT)
    out = []
    for text in items:
        out.append(Paragraph('<font color="%s">•</font>&nbsp;&nbsp;%s' % (bullet_color.hexval().replace("0x", "#"), esc(text)), st))
        out.append(Spacer(1, 2))
    return out


def build_call_sheet(supplier: dict, calls: list[dict] | None = None, case_id: str = "") -> bytes:
    s = styles()
    s["body_small"] = style("cs_body", fontSize=7.9, leading=10.3, textColor=INK_SOFT)
    s["small"] = style("cs_small", fontSize=6.8, leading=8.8, textColor=MUTED)
    s["title"] = style("cs_title", fontName=SANS_SEMI, fontSize=16, leading=19.5, textColor=INK)
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=42 * mm, bottomMargin=20 * mm,
        title="Hold supplier call sheet", author="Hold",
        subject="Callback check for supplier bank details", creator="Hold",
    )
    ref = ("Case %s" % case_id) if case_id else "Supplier %s" % (supplier.get("id") or "")
    story = []

    story.append(Paragraph("Supplier callback check", s["title"]))
    story.append(Spacer(1, 2))
    story.append(Paragraph("Call the number saved in Hold before this email. Never call a number inside the email.", s["body_small"]))
    story.append(Spacer(1, 3))
    story.append(Paragraph("Printed %s%s" % (datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                                             ("  ·  Case %s" % esc(case_id)) if case_id else ""), s["small"]))
    story.append(Spacer(1, 6))
    story.append(_info_table(supplier))
    story.append(Spacer(1, 4))

    story += _sec("01", "Before you call")
    story += _bullets([
        "Call only the number saved in Hold before this problem. Never call a number inside the email.",
        "Have the email open and the case ID ready.",
        "If no phone number is saved, get it from a signed contract or the supplier's old invoice, not from this email.",
    ])
    story.append(Spacer(1, 4))

    story += _sec("02", "What to say")
    quote = ('"Hello, this is ____ from ____. We received an email asking us to change your bank account. '
             'I am calling the number we already have on file to check it. Can you confirm your account name and number?"')
    story.append(panel([Paragraph(esc(quote), s["body_small"])], background=PANEL_WARM, accent=AMBER, padding=9))
    story.append(Spacer(1, 4))
    story += _bullets([
        "Ask: Did you send an email in the last 30 days asking us to change your bank details?",
        "Ask: Which bank, account name and account number do you use for our payments?",
        "Ask: Who else can confirm this change if you are not available?",
        "Write down the name of the person you spoke to and the time of the call.",
    ])
    story.append(Spacer(1, 4))

    story += _sec("03", "Stop and treat the email as fraud if")
    stop = [
        "They say they sent no email or made no change.",
        "They ask you to pay a new account not confirmed on this call.",
        "Someone pressures you, rushes you, or asks you to keep it secret.",
        "You could not reach the supplier. Do not pay until you do.",
    ]
    hold_col = VERDICT_COLOR["HOLD"].hexval().replace("0x", "#")
    story += _bullets(stop, bullet_color=VERDICT_COLOR["HOLD"])
    story.append(Spacer(1, 4))

    story += _sec("04", "Call record")
    outcome_rows = [
        [Paragraph("TICK", s["th"]), Paragraph("OUTCOME", s["th"]), Paragraph("WHAT IT MEANS", s["th"])],
        [Paragraph("[&nbsp;&nbsp;]", s["td_bold"]), Paragraph("Confirmed change", s["td_bold"]),
         Paragraph("Update the supplier only after written confirmation on company email or letter.", s["td_small"])],
        [Paragraph("[&nbsp;&nbsp;]", s["td_bold"]), Paragraph("No change", s["td_bold"]),
         Paragraph("Treat the email as fraud. Save the case and call the bank.", s["td_small"])],
        [Paragraph("[&nbsp;&nbsp;]", s["td_bold"]), Paragraph("Not reached", s["td_bold"]),
         Paragraph("Do not pay. Try again later on the saved number.", s["td_small"])],
        [Paragraph("[&nbsp;&nbsp;]", s["td_bold"]), Paragraph("Not sure", s["td_bold"]),
         Paragraph("Escalate to the owner before any payment.", s["td_small"])],
    ]
    ot = clean_table(outcome_rows, [15 * mm, 40 * mm, CONTENT_WIDTH - 55 * mm])
    ot.setStyle(TableStyle([("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]))
    story.append(ot)
    story.append(Spacer(1, 5))
    fill = [
        [Paragraph("Person spoken to:&nbsp;&nbsp;__________________________", s["body_small"]),
         Paragraph("Time:&nbsp;&nbsp;______________", s["body_small"])],
        [Paragraph("Notes:&nbsp;&nbsp;________________________________________________________________", s["body_small"]), ""],
        [Paragraph("Call logged by:&nbsp;&nbsp;____________________", s["body_small"]),
         Paragraph("Signature:&nbsp;&nbsp;____________________", s["body_small"])],
    ]
    ft = Table(fill, colWidths=[CONTENT_WIDTH * 0.58, CONTENT_WIDTH * 0.42])
    ft.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("SPAN", (0, 1), (1, 1)),
    ]))
    story.append(ft)

    if calls:
        story.append(Spacer(1, 10))
        story += _sec("05", "Recent calls")
        crows = [[Paragraph("TIME (UTC)", s["th"]), Paragraph("OUTCOME", s["th"]), Paragraph("NOTES", s["th"])]]
        for x in calls[:8]:
            outcome = OUTCOMES.get(x.get("outcome", ""), x.get("outcome", "") or "-")
            crows.append([Paragraph(esc(str(x.get("created_at", ""))[:16]), s["mono_small"]),
                          Paragraph(esc(outcome), s["td_small"]),
                          Paragraph(esc(x.get("notes") or "-"), s["td_small"])])
        story.append(clean_table(crows, [34 * mm, 56 * mm, CONTENT_WIDTH - 90 * mm]))

    def _header(canv, d):
        draw_header(canv, d, "Supplier call sheet", ref)

    doc.build(story, onFirstPage=_header, onLaterPages=_header, canvasmaker=canvas_maker(ref, "Supplier call sheet"))
    return buf.getvalue()

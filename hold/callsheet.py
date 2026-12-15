"""Supplier call sheet: a one-page PDF a staff member fills in while ringing the supplier on the saved number."""
from __future__ import annotations

import io
from datetime import datetime, timezone

from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

OUTCOMES = {
    "confirmed": "They confirmed the bank change",
    "no_change": "They sent no request. Treat the email as fraud",
    "not_reached": "I could not reach them. Do not pay yet",
    "unsure": "I am not sure. Escalate to the owner",
}


def _wrap(text: str, width: int = 96) -> list[str]:
    words = str(text or "").split()
    lines, cur = [], ""
    for w in words:
        if len(cur) + len(w) + 1 > width:
            lines.append(cur)
            cur = w
        else:
            cur = (cur + " " + w).strip()
    if cur:
        lines.append(cur)
    return lines or [""]


def build_call_sheet(supplier: dict, calls: list[dict] | None = None, case_id: str = "") -> bytes:
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    w, h = A4
    y = h - 54
    c.setFont("Helvetica-Bold", 15)
    c.drawString(48, y, "Supplier call sheet")
    y -= 20
    c.setFont("Helvetica", 9)
    c.drawString(48, y, "Printed " + datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC") + ("   Case " + case_id if case_id else ""))
    c.line(48, y - 6, w - 48, y - 6)
    y -= 28

    rows = [
        ("Supplier", supplier.get("name", "")),
        ("Phone on file", supplier.get("phone") or "MISSING - add the number you already know before calling"),
        ("Domain", supplier.get("domain") or "-"),
        ("Contact email", supplier.get("email") or "-"),
        ("Bank account on file", ((supplier.get("bank") or "") + " " + (supplier.get("account") or "")).strip() or "-"),
    ]
    c.setFont("Helvetica", 10)
    for label, value in rows:
        c.setFont("Helvetica-Bold", 9)
        c.drawString(48, y, label.upper())
        c.setFont("Helvetica", 11)
        y -= 14
        for line in _wrap(value, 88):
            c.drawString(58, y, line)
            y -= 14
        y -= 5

    def block(title: str, lines: list[str], bold: bool = False):
        nonlocal y
        if y < 150:
            c.showPage()
            y = h - 54
        c.setFont("Helvetica-Bold", 11)
        c.drawString(48, y, title)
        y -= 15
        c.setFont("Helvetica-Bold" if bold else "Helvetica", 10)
        for text in lines:
            for line in _wrap(text, 96):
                if y < 54:
                    c.showPage()
                    y = h - 54
                    c.setFont("Helvetica-Bold" if bold else "Helvetica", 10)
                c.drawString(48, y, line)
                y -= 14
        y -= 10

    block("Before you call", [
        "1. Call only the number saved in Hold before this problem. Never call a number inside the email.",
        "2. Have the email open and the case ID ready.",
        "3. If no phone number is saved, get it from a signed contract or the supplier's old invoice, not from this email.",
    ])
    acct = (supplier.get("account") or "the account number we have on file")
    block("What to say", [
        "\"Hello, this is ____ from ____. We received an email asking us to change your bank account. "
        "I am calling the number we already have on file to check it. Can you confirm your account name and number?\"",
        "Ask: Did you send an email in the last 30 days asking us to change your bank details?",
        "Ask: Which bank, account name and account number do you use for our payments?",
        "Ask: Who else can confirm this change if you are not available?",
        "Write down the name of the person you spoke to and the time of the call.",
    ])
    block("Stop and treat the email as fraud if", [
        "- They say they sent no email or made no change.",
        "- They ask you to pay a new account not confirmed on this call.",
        "- Someone pressures you, rushes you, or asks you to keep it secret.",
        "- You could not reach the supplier. Do not pay until you do.",
    ], bold=False)
    block("Outcome (tick one)", [
        "[  ] Confirmed change - update supplier only after written confirmation on company email or letter.",
        "[  ] No change - treat the email as fraud. Save the case and call the bank.",
        "[  ] Not reached - do not pay. Try again later on the saved number.",
        "[  ] Not sure - escalate to the owner before any payment.",
        "Person spoken to: ____________________   Time: __________",
        "Notes: ______________________________________________________",
        "Call logged by: ____________________   Signature: ____________________",
    ])
    if calls:
        block("Recent calls", [
            "%s  %s  %s" % (str(x.get("created_at", ""))[:16], OUTCOMES.get(x.get("outcome", ""), x.get("outcome", "")), x.get("notes") or "")
            for x in calls[:8]
        ])
    c.save()
    return buf.getvalue()

"""Bank recall letter: build a one-page PDF from a checked email case."""
from __future__ import annotations

from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas


def build_recall_letter(report: dict, path: str) -> str:
    c = canvas.Canvas(path, pagesize=A4)
    w, h = A4
    y = h - 60
    c.setFont("Helvetica-Bold", 14)
    c.drawString(50, y, "Request to recall a fraudulent transfer")
    y -= 22
    c.setFont("Helvetica", 10)
    c.line(50, y, w - 50, y)
    y -= 18
    c.drawString(50, y, "Date: ____________________")
    y -= 16
    c.drawString(50, y, "To: The Fraud Desk, ____________________ Bank")
    y -= 16
    c.drawString(50, y, "From: ____________________ (account name), phone ____________________")
    y -= 26
    lines = [
        "I ask you to freeze the beneficiary account named below and start a recall of my transfer.",
        "",
        "Case ID: %s    Checked: %s" % (report.get("case_id", ""), report.get("checked_at", "")),
        "Evidence: original email sha256 %s" % report.get("sha256", ""),
        "Verdict from Hold: %s. Score %s." % (report.get("verdict", ""), report.get("score", "")),
    ]
    pays = report.get("payments", {}) or {}
    accts = pays.get("accounts") or []
    if accts:
        a = accts[0]
        lines.append("Account number in the fraudulent email: %s (%s)" % (a.get("account", ""), a.get("bank", "") or "bank not named"))
    if pays.get("amounts"):
        lines.append("Amount requested: %s" % ", ".join(x.get("text", "") if isinstance(x, dict) else str(x) for x in pays["amounts"][:3]))
    em = report.get("email", {}) or {}
    lines += [
        "Sender: %s <%s>" % (em.get("from_name", ""), em.get("from_addr", "")),
        "Subject: %s" % em.get("subject", ""),
        "Date on email: %s" % em.get("date", ""),
        "",
        "Why I believe this email is fraudulent:",
    ]
    for f in (report.get("findings") or [])[:8]:
        lines.append("- %s: %s" % (f.get("title", ""), f.get("detail", ""))[:150])
    lines += [
        "",
        "I attach the Hold evidence pack (PDF and JSON) with the original email and its hash-chained custody log.",
        "Please confirm in writing that the beneficiary account is frozen and tell me what else you need.",
    ]
    for text in lines:
        if y < 70:
            c.showPage()
            y = h - 60
            c.setFont("Helvetica", 10)
        c.setFont("Helvetica-Bold" if text.endswith(":") else "Helvetica", 10)
        c.drawString(50, y, text[:105])
        y -= 15
    y -= 20
    c.drawString(50, y, "Signature: ____________________")
    c.save()
    return path

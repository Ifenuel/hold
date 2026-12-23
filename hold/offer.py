"""What a company pays, and the invoice I send before I raise their limit."""
from __future__ import annotations

from io import BytesIO

from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas

OFFERS = (
    {
        "id": "desk",
        "name": "Desk",
        "price": "₦150,000",
        "naira": 150000,
        "checks": "1,000 email checks a day",
        "fit": "A clinic, a firm or a supplier with one person paying the bills.",
    },
    {
        "id": "finance",
        "name": "Finance",
        "price": "₦400,000",
        "naira": 400000,
        "checks": "10,000 email checks a day",
        "fit": "A company whose finance team pays suppliers every week.",
    },
)
QUOTE = {
    "name": "Bank or fintech",
    "fit": "A bank or a fintech does not get a listed price. I write the quote after I see how the transfers run.",
}


def offer_by_id(plan: str) -> dict | None:
    key = (plan or "").strip().lower()
    for row in OFFERS:
        if row["id"] == key:
            return row
    return None


def build_invoice(buf, number: str, issued: str, due: str, org_name: str, email: str, offer: dict) -> None:
    c = canvas.Canvas(buf, pagesize=A4)
    w, h = A4
    left = 22 * mm
    y = h - 24 * mm
    c.setFillColorRGB(0.12, 0.14, 0.16)
    c.setFont("Times-Bold", 20)
    c.drawString(left, y, "Hold")
    c.setFont("Times-Roman", 11)
    y -= 7 * mm
    c.drawString(left, y, "Invoice " + number)
    y -= 14 * mm
    c.setFont("Times-Bold", 12)
    c.drawString(left, y, "From")
    c.setFont("Times-Roman", 11)
    y -= 6 * mm
    c.drawString(left, y, "Emmanuel Awoyo")
    y -= 5 * mm
    c.drawString(left, y, "Lagos")
    y -= 5 * mm
    c.drawString(left, y, "awoyoemmanuel12@gmail.com")
    y -= 12 * mm
    c.setFont("Times-Bold", 12)
    c.drawString(left, y, "To")
    c.setFont("Times-Roman", 11)
    y -= 6 * mm
    c.drawString(left, y, (org_name or "Organisation")[:120])
    y -= 5 * mm
    c.drawString(left, y, (email or "")[:120])
    y -= 12 * mm
    c.setFont("Times-Bold", 12)
    c.drawString(left, y, "Issued")
    c.drawString(left + 70 * mm, y, "Due")
    c.setFont("Times-Roman", 11)
    y -= 6 * mm
    c.drawString(left, y, issued)
    c.drawString(left + 70 * mm, y, due)
    y -= 14 * mm
    c.setStrokeColorRGB(0.75, 0.75, 0.75)
    c.line(left, y, w - left, y)
    y -= 10 * mm
    c.setFont("Times-Bold", 12)
    c.drawString(left, y, offer["name"] + " — one month")
    c.drawRightString(w - left, y, offer["price"])
    c.setFont("Times-Roman", 11)
    y -= 7 * mm
    c.drawString(left, y, offer["checks"] + ". Shared suppliers, pay checks, call sheets and evidence packs.")
    y -= 6 * mm
    c.drawString(left, y, offer["fit"])
    y -= 16 * mm
    c.setFont("Times-Bold", 12)
    c.drawString(left, y, "Amount due")
    c.drawRightString(w - left, y, offer["price"])
    y -= 14 * mm
    c.setFont("Times-Roman", 10)
    lines = [
        "Payment is by transfer. This invoice does not charge a card.",
        "Write to awoyoemmanuel12@gmail.com for the account to pay.",
        "I raise the daily limit after the transfer shows.",
        "Hold does not move the company's money. The app that calls Hold must refuse a debit when the answer is HOLD.",
        "The agreement on the Hold site is part of this invoice.",
    ]
    for line in lines:
        c.drawString(left, y, line)
        y -= 5.5 * mm
    c.showPage()
    c.save()


def invoice_pdf(number: str, issued: str, due: str, org_name: str, email: str, offer: dict) -> bytes:
    buf = BytesIO()
    build_invoice(buf, number, issued, due, org_name, email, offer)
    return buf.getvalue()

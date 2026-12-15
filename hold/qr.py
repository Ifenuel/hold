"""Read QR codes inside email images and pull out the payment details hidden in them."""
from __future__ import annotations

import re
import urllib.parse
from io import BytesIO

from .lookalike import bank_name_in

IMAGE_TYPES = {"image/png", "image/jpeg", "image/jpg", "image/webp", "image/gif", "image/bmp"}
MAX_IMAGES = 10
MAX_IMAGE_BYTES = 1_500_000


def decode_qr_images(images: list[dict]) -> list[dict]:
    """Decode every QR code found in the image parts of an email."""
    out: list[dict] = []
    if not images:
        return out
    try:
        import zxingcpp
        from PIL import Image
    except Exception:
        return out
    seen = set()
    for img in images[:MAX_IMAGES]:
        try:
            im = Image.open(BytesIO(img.get("data") or b""))
            found = zxingcpp.read_barcodes(im)
        except Exception:
            continue
        for code in found:
            try:
                fmt = str(getattr(code, "format", "") or "")
                text = (getattr(code, "text", "") or "").strip()
            except Exception:
                continue
            if not text or ("QR" not in fmt.upper() and fmt):
                continue
            key = (img.get("name", ""), text)
            if key in seen:
                continue
            seen.add(key)
            out.append({"source": img.get("name", "image"), "format": fmt.split(".")[-1], "text": text[:1000]})
    return out


def summarize_qr(codes: list[dict]) -> list[dict]:
    """Turn decoded QR text into payment or link facts Hold can compare."""
    out = []
    for c in codes:
        text = (c.get("text") or "").strip()
        low = text.lower()
        item = {"source": c.get("source", "image"), "text": text[:400], "kind": "text",
                "payee": "", "account": "", "amount": "", "bank": "", "url": "", "domain": ""}
        if low.startswith(("http://", "https://")):
            item["kind"] = "link"
            item["url"] = text[:500]
            item["domain"] = (urllib.parse.urlparse(text).hostname or "").lower()
        elif low.startswith("upi:"):
            item["kind"] = "payment"
            q = urllib.parse.parse_qs(urllib.parse.urlparse(text).query)
            item["payee"] = (q.get("pn") or [""])[0][:80]
            item["account"] = (q.get("pa") or [""])[0][:80]
            item["amount"] = (q.get("am") or [""])[0][:30]
            item["url"] = text[:500]
        else:
            acct = re.search(r"\b(\d{10})\b", text)
            amt = re.search(r"(?:NGN|N|US\$|USD|\$|GBP|£|EUR|€|INR|₹)\s?\d[\d,]*(?:\.\d{1,2})?", text, re.I)
            upi_id = re.search(r"\b[A-Za-z0-9._-]{2,}@[A-Za-z][A-Za-z0-9.-]{1,}\b", text)
            words = ("pay", "payment", "account", "acct", "bank", "transfer", "beneficiary", "invoice",
                     "bitcoin", "btc", "usdt", "wallet", "crypto", "iban", "swift", "upi", "deposit")
            if acct or amt or upi_id or any(w in low for w in words):
                item["kind"] = "payment"
                item["account"] = (acct.group(1) if acct else (upi_id.group(0) if upi_id else ""))[:80]
                item["amount"] = amt.group(0).strip() if amt else ""
                banks = bank_name_in(low)
                item["bank"] = banks[0].title() if banks else ""
        out.append(item)
    return out

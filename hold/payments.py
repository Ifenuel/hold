"""Find money talk in an email: bank details, amounts, and pressure words."""
from __future__ import annotations

import re

from .lookalike import BANK_NAMES

PAYMENT_WORDS = (
    "invoice", "payment", "remittance", "transfer", "bank detail", "account detail",
    "account number", "beneficiary", "wire", "deposit", "payable", "outstanding",
    "proforma", "purchase order", "supplier", "vendor", "payroll", "salary",
    "refund", "subscription", "billing",
)

CHANGE_WORDS = (
    "change of account", "change of bank", "changed our account", "changed our bank",
    "new account", "new bank details", "new account details", "updated account",
    "updated bank details", "update our bank", "please note the new", "our account has changed",
    "account has changed", "bank account has changed", "new account number", "changed account",
    "switch to", "use the following account", "use this account", "different account",
    "temporarily use", "new beneficiary",
)

URGENCY_WORDS = (
    "urgent", "immediately", "as soon as possible", "final notice", "last warning",
    "within 24 hours", "within 48 hours", "expire", "expires", "expiring",
    "suspended", "blocked", "locked", "deactivated", "avoid", "act now", "right away",
    "before close of business", "today",
)

GENERIC_GREETING = ("dear customer", "dear user", "dear client", "dear sir/madam", "dear sir", "dear madam")

AMOUNT_RE = re.compile(
    r"(?:₦|NGN\s?|N(?=\s?\d)|US\$|\$|USD\s?|£|GBP\s?|€|EUR\s?)\s?(\d[\d,]*(?:\.\d{1,2})?)",
    re.I,
)
ACCOUNT_RE = re.compile(r"\b(\d{10})\b")
LONG_NUM_RE = re.compile(r"\b(\d{11,16})\b")


def _snippet(text: str, start: int, end: int, pad: int = 45) -> str:
    a = max(0, start - pad)
    b = min(len(text), end + pad)
    return " ".join(text[a:b].split())


def find_keywords(text: str, words: tuple[str, ...]) -> list[dict]:
    low = (text or "").lower()
    hits = []
    for w in words:
        idx = low.find(w)
        if idx >= 0:
            hits.append({"word": w, "context": _snippet(low, idx, idx + len(w))})
    return hits


def find_payment_words(subject: str, body: str) -> list[dict]:
    return find_keywords(subject + "\n" + body, PAYMENT_WORDS)


def find_change_words(subject: str, body: str) -> list[dict]:
    return find_keywords(subject + "\n" + body, CHANGE_WORDS)


def find_urgency(subject: str, body: str) -> list[dict]:
    return find_keywords(subject + "\n" + body, URGENCY_WORDS)


def find_generic_greeting(body: str) -> bool:
    low = (body or "").lower()
    return any(g in low for g in GENERIC_GREETING)


def find_amounts(text: str) -> list[dict]:
    out = []
    for m in AMOUNT_RE.finditer(text or ""):
        out.append({"text": m.group(0).strip(), "value": m.group(1), "context": _snippet(text, m.start(), m.end())})
    return out[:15]


def _bank_near(text: str) -> str:
    low = (text or "").lower()
    for b in BANK_NAMES:
        if b in low:
            return b.title()
    return ""


def find_accounts(text: str) -> list[dict]:
    """10-digit numbers that sit next to words about payment. NUBAN accounts are 10 digits."""
    text = text or ""
    out = []
    seen = set()
    contexts = list(ACCOUNT_RE.finditer(text))
    for m in contexts:
        acct = m.group(1)
        if acct in seen:
            continue
        around = _snippet(text, m.start(), m.end(), 45).lower()
        if not any(w in around for w in ("account", "acct", "nuban", "transfer", "bank", "beneficiary", "pay", "deposit", "send", "remit")):
            continue
        seen.add(acct)
        out.append({"account": acct, "bank": _bank_near(around), "context": _snippet(text, m.start(), m.end(), 45)})
    return out

"""Nigerian account numbers. The last digit is a check digit from the bank code."""
from __future__ import annotations

import re

# CBN weights for a 3-digit bank code plus the first 9 digits of the account.
_WEIGHTS = (3, 7, 3, 3, 7, 3, 3, 7, 3, 3, 7, 3)

# Names staff actually type. The code is the 3-digit one the NUBAN check uses.
_BANKS = (
    ("044", ("access bank", "access")),
    ("050", ("ecobank",)),
    ("063", ("diamond bank", "diamond")),
    ("011", ("first bank", "firstbank", "fb")),
    ("214", ("fcmb", "first city monument")),
    ("070", ("fidelity bank", "fidelity")),
    ("058", ("gtbank", "guaranty trust", "guaranty", "gtb", "gtco")),
    ("030", ("heritage bank", "heritage")),
    ("301", ("jaiz bank", "jaiz")),
    ("082", ("keystone bank", "keystone")),
    ("076", ("polaris bank", "polaris", "skye bank", "skye")),
    ("101", ("providus bank", "providus")),
    ("221", ("stanbic ibtc", "stanbic")),
    ("068", ("standard chartered", "standard chartered bank")),
    ("232", ("sterling bank", "sterling")),
    ("032", ("union bank", "union")),
    ("033", ("uba", "united bank for africa")),
    ("215", ("unity bank", "unity")),
    ("035", ("wema bank", "wema", "alat")),
    ("057", ("zenith bank", "zenith")),
)


def digits(value: str) -> str:
    return re.sub(r"\D", "", value or "")


def make_nuban(bank_code: str, first_nine: str) -> str:
    """Build a 10-digit account whose last digit matches the bank code."""
    code = digits(bank_code)
    nine = digits(first_nine)
    if len(code) != 3 or len(nine) != 9:
        raise ValueError("A NUBAN check needs a 3-digit bank code and 9 account digits.")
    total = sum(int(d) * w for d, w in zip(code + nine, _WEIGHTS))
    check = (10 - (total % 10)) % 10
    return nine + str(check)


def nuban_status(bank_code: str, account: str) -> str:
    """ok, bad, or unchecked. Unchecked means the bank code is not 3 digits."""
    code = digits(bank_code)
    acct = digits(account)
    if len(acct) != 10:
        return "bad"
    if len(code) != 3:
        return "unchecked"
    total = sum(int(d) * w for d, w in zip(code + acct[:9], _WEIGHTS))
    check = (10 - (total % 10)) % 10
    return "ok" if int(acct[9]) == check else "bad"


def bank_code_of(value: str) -> tuple[str, str]:
    """Return (code, label). A 3-digit code is used as-is. A known bank name maps to its code."""
    raw = (value or "").strip()
    compact = digits(raw)
    if len(compact) == 3 and compact == re.sub(r"\s", "", raw):
        return compact, raw
    if len(compact) in (5, 6) and compact == re.sub(r"\s", "", raw):
        return compact, raw
    low = re.sub(r"[^a-z0-9 ]", " ", raw.lower())
    low = " ".join(low.split())
    for code, names in _BANKS:
        for name in names:
            if name in low:
                return code, raw
    return compact, raw


_DROP = {
    "ltd", "limited", "plc", "inc", "nigeria", "nig", "ent", "enterprises",
    "enterprise", "co", "company", "and", "the", "of",
}


def _tokens(name: str) -> set[str]:
    words = re.findall(r"[a-z0-9]+", (name or "").lower())
    return {w for w in words if w not in _DROP and len(w) > 1}


def names_match(supplier_name: str, account_name: str) -> bool:
    left = _tokens(supplier_name)
    right = _tokens(account_name)
    if not left or not right:
        return False
    return left <= right or right <= left

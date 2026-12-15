"""Lookalike domains, domain age and free mail checks."""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from difflib import SequenceMatcher

import httpx

from . import config
from .domains import registrable_domain, sld

FREE_MAIL = {
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.uk", "yahoo.fr", "ymail.com",
    "hotmail.com", "outlook.com", "live.com", "msn.com", "icloud.com", "me.com", "mac.com",
    "aol.com", "proton.me", "protonmail.com", "gmx.com", "mail.com", "zoho.com", "yandex.com",
    "rocketmail.com", "hotmail.co.uk", "outlook.ng", "yahoo.com.ng",
}

LURE_WORDS = (
    "secure", "verify", "verification", "login", "signin", "update", "alert", "support",
    "helpdesk", "billing", "invoice", "payment", "pay", "account", "portal", "official",
    "notify", "notification", "service", "office", "mail", "team", "hr", "finance",
    "treasury", "dispatch", "tracking", "delivery", "confirm",
)

# Nigerian and global bank names that scammers put in display names.
BANK_NAMES = (
    "access bank", "gtbank", "guaranty trust", "zenith bank", "uba", "united bank for africa",
    "first bank", "fidelity bank", "union bank", "sterling bank", "wema bank", "stanbic",
    "polaris bank", "fcmb", "ecobank", "jaiz bank", "providus bank", "keystone bank",
    "unity bank", "kuda", "opay", "palmpay", "moniepoint", "carbon", "fairmoney",
    "central bank of nigeria", "cbn", "nibss", "paystack", "flutterwave", "interswitch",
)

SHARED_LEGIT = {
    "onmicrosoft.com", "sharepoint.com", "googleusercontent.com", "amazonaws.com",
    "firebaseapp.com", "web.app", "blogspot.com", "wixsite.com", "wordpress.com",
    "github.io", "vercel.app", "netlify.app", "pages.dev", "azurewebsites.net",
    "outlook.com", "hotmail.com", "gmail.com", "yahoo.com", "proton.me", "protonmail.com",
}

_rdap_cache: dict[str, dict] = {}


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost))
        prev = cur
    return prev[-1]


def is_free_mail(domain: str) -> bool:
    return registrable_domain(domain) in FREE_MAIL


def is_non_ascii_domain(domain: str) -> bool:
    return any(ord(c) > 127 for c in (domain or ""))


def compare_domains(suspect: str, reference: str) -> dict:
    """Is suspect imitating reference? Returns reasons when it looks like a copy."""
    s_dom = registrable_domain(suspect)
    r_dom = registrable_domain(reference)
    out = {"match": False, "reasons": [], "suspect": s_dom, "reference": r_dom, "score": 0.0}
    if not s_dom or not r_dom:
        return out
    if s_dom == r_dom:
        return out
    if s_dom.endswith("." + r_dom):
        return out
    if s_dom in SHARED_LEGIT:
        return out
    s = sld(suspect)
    r = sld(reference)
    if not s or not r or len(r) < 3:
        return out
    reasons: list[str] = []

    if is_non_ascii_domain(suspect):
        reasons.append("Uses letters that only look like normal letters (mixed alphabet)")

    s_flat = s.replace("-", "")
    r_flat = r.replace("-", "")
    if s_flat == r_flat and s != r:
        reasons.append("Same name with a hyphen added")

    if len(r_flat) >= 4 and levenshtein(s_flat, r_flat) <= 2 and s_flat != r_flat:
        reasons.append("Nearly the same spelling (one or two letters different)")

    if r_flat and r_flat in s_flat and s_flat != r_flat and len(s_flat) - len(r_flat) <= 14:
        added = s_flat.replace(r_flat, "", 1)
        reasons.append("Uses the real name '%s' and adds '%s'" % (r, added or "extra letters"))

    for w in LURE_WORDS:
        if w in s and w not in r:
            prev = LURE_WORDS[max(0, LURE_WORDS.index(w)):]
            if any(w in s for w in LURE_WORDS) and (r_flat in s_flat or levenshtein(s_flat, r_flat) <= 3 or SequenceMatcher(None, s_flat, r_flat).ratio() >= 0.72):
                reasons.append("Adds the word '%s'" % w)
                break

    # de-duplicate
    seen = []
    for x in reasons:
        if x not in seen:
            seen.append(x)

    if seen:
        out["match"] = True
        out["reasons"] = seen
        out["score"] = round(min(1.0, 0.45 + 0.15 * len(seen)), 2)
    return out


def bank_name_in(text: str) -> list[str]:
    low = (text or "").lower()
    hits = []
    for name in BANK_NAMES:
        if re.search(r"(?<![a-z])" + re.escape(name) + r"(?![a-z])", low):
            if name not in hits:
                hits.append(name)
    return hits


def _whois(reg: str) -> dict:
    """Fallback for domain endings without RDAP: ask the registry WHOIS server."""
    import socket

    out = {"created": "", "registrar": ""}
    sock = None
    try:
        sock = socket.create_connection(("whois.iana.org", 43), timeout=4)
        sock.sendall((reg.split(".")[-1] + "\r\n").encode())
        reply = sock.recv(4096).decode("utf-8", errors="ignore")
        sock.close()
        server = ""
        for line in reply.splitlines():
            if line.lower().startswith("whois:"):
                server = line.split(":", 1)[1].strip()
                break
        if not server:
            return out
        sock = socket.create_connection((server, 43), timeout=4)
        sock.sendall((reg + "\r\n").encode())
        chunks = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
            if sum(len(x) for x in chunks) > 200000:
                break
        text = b"".join(chunks).decode("utf-8", errors="ignore")
        for line in text.splitlines():
            low = line.lower()
            if not out["created"] and any(k in low for k in ("creation date", "created on", "created:", "registered on", "registration date")):
                out["created"] = line.split(":", 1)[-1].strip()
            if not out["registrar"] and low.startswith("registrar:"):
                out["registrar"] = line.split(":", 1)[-1].strip()
    except Exception:
        pass
    finally:
        try:
            if sock:
                sock.close()
        except Exception:
            pass
    return out


def rdap_info(domain: str) -> dict:
    """Registration date and registrar from RDAP. Real registry data, no API key."""
    reg = registrable_domain(domain)
    out = {"ok": False, "domain": reg, "created": "", "age_days": None, "registrar": "", "expires": "", "error": ""}
    if not reg:
        return out
    if config.OFFLINE:
        out["error"] = "offline"
        return out
    if reg in _rdap_cache and _rdap_cache[reg].get("ok"):
        return dict(_rdap_cache[reg])
    servers = []
    try:
        import dns.resolver

        try:
            ans = dns.resolver.resolve("rdap." + ".".join(reg.split(".")[-2:]), "A", lifetime=3)
            servers = [str(ans.ttl)] if False else []
        except Exception:
            servers = []
        url = "https://rdap.org/domain/" + reg
        r = httpx.get(url, timeout=config.HTTP_TIMEOUT, follow_redirects=True, headers={"Accept": "application/rdap+json"})
        if r.status_code == 404:
            out["error"] = "domain not found in RDAP"
            return out
        if r.status_code >= 400:
            out["error"] = "RDAP answered HTTP %s" % r.status_code
            return out
        data = r.json()
        for ev in data.get("events", []) or []:
            act = (ev.get("eventAction") or "").lower()
            date = ev.get("eventDate") or ""
            if act == "registration" and date:
                out["created"] = date
            if act in ("expiration", "expiry") and date:
                out["expires"] = date
        for ent in data.get("entities", []) or []:
            roles = [x.lower() for x in (ent.get("roles") or [])]
            if "registrar" in roles:
                vcard = ent.get("vcardArray") or []
                if len(vcard) > 1 and isinstance(vcard[1], list):
                    for item in vcard[1]:
                        if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                            out["registrar"] = str(item[3])
                            break
        if out["created"]:
            try:
                dt = datetime.fromisoformat(out["created"].replace("Z", "+00:00"))
                out["age_days"] = max(0, (datetime.now(timezone.utc) - dt).days)
                out["ok"] = True
            except Exception:
                out["error"] = "could not read registration date"
        else:
            out["error"] = "no registration date in RDAP reply"
    except Exception as e:
        out["error"] = "RDAP lookup failed: " + type(e).__name__
    if not out["ok"]:
        w = _whois(reg)
        if w.get("created"):
            out["created"] = w["created"]
            out["registrar"] = out["registrar"] or w.get("registrar", "")
            for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%d", "%d-%b-%Y", "%Y/%m/%d"):
                try:
                    dt = datetime.strptime(out["created"][:26].replace(" ", "T") if fmt.startswith("%Y-%m-%dT") else out["created"][:10], fmt)
                    dt = dt.replace(tzinfo=timezone.utc)
                    out["age_days"] = max(0, (datetime.now(timezone.utc) - dt).days)
                    out["ok"] = True
                    out["error"] = ""
                    break
                except Exception:
                    continue
            if not out["ok"]:
                out["error"] = "WHOIS date could not be read: " + out["created"][:30]
    if out["ok"]:
        _rdap_cache[reg] = dict(out)
    return out

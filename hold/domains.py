"""Domain helpers that need no network."""
from __future__ import annotations

from urllib.parse import urlparse

MULTI_SUFFIXES = {
    "com.ng", "org.ng", "gov.ng", "edu.ng", "net.ng", "mil.ng", "sch.ng",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "co.za", "org.za", "co.ke", "or.ke",
    "com.gh", "com.au", "net.au", "co.in", "com.br", "com.mx", "co.jp",
}


def registrable_domain(domain: str) -> str:
    """example.co.uk -> example.co.uk, mail.example.com -> example.com"""
    d = (domain or "").strip().lower().strip(".")
    if not d:
        return ""
    labels = d.split(".")
    if len(labels) < 2:
        return d
    last2 = ".".join(labels[-2:])
    if last2 in MULTI_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last2


def sld(domain: str) -> str:
    """The name part: mail.access-bank.com.ng -> access-bank"""
    reg = registrable_domain(domain)
    if not reg:
        return ""
    labels = reg.split(".")
    return labels[0] if labels else ""


def same_org(a: str, b: str) -> bool:
    ra, rb = registrable_domain(a), registrable_domain(b)
    return bool(ra and ra == rb)


def host_from_url(url: str) -> str:
    try:
        p = urlparse(url if "://" in url else "http://" + url)
        host = (p.hostname or "").lower().strip(".")
        if host.startswith("www."):
            host = host[4:]
        return host
    except Exception:
        return ""

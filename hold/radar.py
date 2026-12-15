"""Lookalike radar: find registered domains that imitate a domain you own."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from .domains import registrable_domain
from .lookalike import rdap_info

PREFIXES = ("verify-", "secure-", "login-", "mail-", "portal-", "support-", "billing-", "account-")


def make_variants(domain: str) -> list[str]:
    reg = registrable_domain(domain.strip().lower())
    if "." not in reg:
        return []
    name, tld = reg.rsplit(".", 1)
    out = set()
    for p in PREFIXES:
        out.add(p + name + "." + tld)
    for i in range(1, len(name)):
        if name[i] != name[i - 1]:
            out.add(name[:i] + name[i] + name[i:] + "." + tld)
            out.add(name[:i] + name[i + 1:] + "." + tld)
    if tld == "com":
        for t in ("ng", "co", "net", "info", "xyz"):
            out.add(name + "." + t)
    elif tld == "ng":
        out.add(name + ".com.ng")
        out.add(name + ".com")
    out.discard(reg)
    return sorted(out)


def radar(domain: str, lookup=None, workers: int = 8) -> dict:
    """Check every variant with RDAP. lookup(domain) must return rdap_info-like dict."""
    reg = registrable_domain(domain.strip().lower())
    lookup = lookup or rdap_info
    own = lookup(reg)
    variants = make_variants(reg)
    found: list[dict] = []

    def check(v: str):
        try:
            info = lookup(v)
        except Exception:
            return None
        if info and info.get("ok"):
            return {"domain": v, "created": info.get("created", ""), "age_days": info.get("age_days"),
                    "registrar": info.get("registrar", "")}
        return None

    with ThreadPoolExecutor(max_workers=workers) as ex:
        for item in ex.map(check, variants):
            if item:
                found.append(item)
    found.sort(key=lambda x: (x.get("age_days") is None, x.get("age_days") or 0))
    return {"domain": reg, "own": {k: own.get(k) for k in ("ok", "created", "age_days", "registrar", "error")},
            "checked": len(variants), "found": found}

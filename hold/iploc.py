"""Approximate IP location and network provider lookup. Not proof of a person's address."""
from __future__ import annotations

import ipaddress

_CACHE: dict[str, dict] = {}
_DATACENTER_WORDS = (
    "google", "amazon", "aws", "microsoft", "azure", "cloudflare", "digitalocean", "ovh",
    "hetzner", "m247", "leaseweb", "vultr", "akamai", "fastly", "oracle", "alibaba",
    "tencent", "linode", "contabo", "scaleway", "mailgun", "sendgrid", "brevo", "mailchimp",
    "postmark", "amazon ses", "constant contact", "klaviyo", "hubspot", "zoho", "sparkpost",
)
_MAIL_WORDS = ("mail", "postmark", "brevo", "sendgrid", "mailgun", "mailchimp", "amazon ses", "smtp", "campaign", "klaviyo", "hubspot", "sparkpost")
_GENERIC_ORG = (
    "ip addresses are assigned", "ip address is assigned", "assigned statically", "assigned dynamically",
    "static ip", "dynamic ip", "not available", "unknown", "private", "reserved",
)
_WEBMAIL_WORDS = (
    "google", "microsoft", "outlook", "yahoo", "zoho", "aol", "icloud", "apple", "yandex",
    "gmx", "proton", "mail.ru", "naver", "fastmail",
)


def _provider_name(conn: dict) -> str:
    """Pick the real network name, not a generic allocation note."""
    for key in ("isp", "org", "domain"):
        value = str(conn.get(key) or "").strip()
        if not value:
            continue
        low = value.lower()
        if any(word in low for word in _GENERIC_ORG):
            continue
        return value
    return ""


def _is_mail_network(name: str) -> bool:
    low = (name or "").lower()
    return any(word in low for word in _MAIL_WORDS)


def _is_webmail(name: str) -> bool:
    low = (name or "").lower()
    return any(word in low for word in _WEBMAIL_WORDS)


def _webmail_service(name: str) -> str:
    low = (name or "").lower()
    if "google" in low:
        return "Gmail"
    if any(w in low for w in ("microsoft", "outlook")):
        return "Outlook or Microsoft 365"
    if "yahoo" in low:
        return "Yahoo Mail"
    if "zoho" in low:
        return "Zoho Mail"
    if "apple" in low or "icloud" in low:
        return "iCloud Mail"
    if "proton" in low:
        return "Proton Mail"
    return "a webmail service"


def lookup_ip(ip: str, timeout: float = 3.0) -> dict:
    ip = (ip or "").strip()
    base = {"ip": ip, "ok": False, "city": "", "region": "", "country": "", "provider": "",
            "asn": "", "datacenter": False, "webmail": False, "proxy": False, "note": ""}
    if not ip:
        return base
    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_loopback or addr.is_reserved or addr.is_multicast:
            base["note"] = "This is a private or local address. It has no public location."
            return base
    except ValueError:
        base["note"] = "The sender IP address is not valid."
        return base
    if ip in _CACHE:
        return dict(_CACHE[ip])
    try:
        import httpx
        r = httpx.get("https://ipwho.is/" + ip, timeout=timeout,
                      params={"fields": "success,country,region,city,connection,security"})
        data = r.json() if r.status_code == 200 else {}
    except Exception:
        data = {}
    if not isinstance(data, dict) or not data.get("success"):
        base["note"] = "Approximate location lookup was not available for this IP."
        _CACHE[ip] = base
        return dict(base)
    conn = data.get("connection") or {}
    sec = data.get("security") or {}
    provider = _provider_name(conn)
    base.update({
        "ok": True,
        "city": data.get("city") or "",
        "region": data.get("region") or "",
        "country": data.get("country") or "",
        "provider": provider,
        "asn": str(conn.get("asn") or ""),
        "datacenter": any(w in provider.lower() for w in _DATACENTER_WORDS),
        "webmail": _is_webmail(provider),
        "proxy": bool(sec.get("proxy") or sec.get("vpn") or sec.get("tor") or sec.get("relay") if isinstance(sec, dict) else False),
    })
    note = "Approximate network location. It is not proof of a person's address. A VPN, proxy or shared network can change it."
    if base["proxy"]:
        note = "This IP is marked as a VPN, proxy or relay exit. The location shown belongs to that network, not the sender."
    elif base["webmail"]:
        service = _webmail_service(provider)
        where = base["country"] or "that country"
        note = ("This IP belongs to %s, the mail delivery network for %s. %s sends mail through its own servers in different countries, so this shows where the %s server is. It does not prove the sender is in %s. Use the message content and the authentication results to judge the sender." % (provider or service, service, service, service, where))
    elif base["datacenter"] and _is_mail_network(provider):
        note = "This IP belongs to %s, an email delivery service. The message was sent through this service, not from the sender's own server. The city is only an estimate." % provider
    elif base["datacenter"]:
        note = "This IP belongs to %s, a hosting or data-centre provider. It can hide the sender's real location. The city is only an estimate." % (provider or "a hosting provider")
    base["note"] = note
    _CACHE[ip] = base
    return dict(base)

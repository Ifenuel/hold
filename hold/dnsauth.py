"""SPF, DKIM and DMARC checks against live DNS. Standard records, standard rules."""
from __future__ import annotations

import ipaddress
import re
import time
from email.message import EmailMessage
from email.parser import BytesParser
from email import policy

import dkim
import dns.exception
import dns.resolver

from . import config
from .domains import same_org

_resolver = dns.resolver.Resolver()
_resolver.lifetime = config.DNS_TIMEOUT
_resolver.timeout = config.DNS_TIMEOUT

DNS_STATUS = {
    "pass": "SPF passed",
    "fail": "SPF failed",
    "softfail": "SPF soft fail",
    "neutral": "SPF neutral",
    "none": "No SPF record",
    "temperror": "SPF lookup error, try again",
    "permerror": "SPF record has an error",
}


def _txt(name: str) -> list[str]:
    try:
        ans = _resolver.resolve(name, "TXT")
        out = []
        for r in ans:
            out.append(b"".join(r.strings).decode("utf-8", errors="replace"))
        return out
    except dns.resolver.NXDOMAIN:
        return []
    except dns.resolver.NoAnswer:
        return []
    except Exception:
        return []


def _a_or_aaaa(name: str, ip: ipaddress._BaseAddress) -> bool:
    rdtype = "A" if ip.version == 4 else "AAAA"
    try:
        ans = _resolver.resolve(name, rdtype)
        return any(ipaddress.ip_address(str(r)) == ip for r in ans)
    except Exception:
        return False


def _a_exists(name: str) -> bool:
    try:
        _resolver.resolve(name, "A")
        return True
    except Exception:
        return False


def _spf_expand(text: str, ip: ipaddress._BaseAddress, sender: str, domain: str) -> str:
    """Expand the common SPF macros used by real senders, including %{ir}."""
    ip_text = str(ip)
    if ip.version == 4:
        reverse = ".".join(reversed(ip_text.split(".")))
    else:
        reverse = ".".join(reversed(ip_text.replace(":", "")))
    values = {
        "i": ip_text,
        "ir": reverse,
        "d": domain,
        "o": domain,
        "s": sender,
        "h": domain,
    }

    def repl(match):
        key = match.group(1).lower()
        return values.get(key, match.group(0))

    return re.sub(r"%\{([a-z]+)(?::[^}]*)?\}", repl, text or "", flags=re.I)


def _mx_hosts(name: str) -> list[str]:
    try:
        ans = _resolver.resolve(name, "MX")
        return [str(r.exchange).rstrip(".").lower() for r in ans]
    except Exception:
        return []


def spf_record(domain: str) -> str:
    for txt in _txt(domain):
        t = txt.strip()
        if t == "v=spf1" or t.lower().startswith("v=spf1 "):
            return t
    return ""


def _spf_eval(domain: str, ip: ipaddress._BaseAddress, sender: str, lookups: list[str], depth: int = 0):
    """Walk an SPF record. Returns (result, matched_by, record)."""
    if depth > 8:
        return "permerror", "too many includes", spf_record(domain)
    rec = spf_record(domain)
    if not rec:
        return "none", "no record", ""
    terms = rec.split()[1:]
    redirect = ""
    for term in terms:
        qual = "+"
        body = term
        if term[:1] in "+-~?":
            qual = term[0]
            body = term[1:]
        low = body.lower()
        if low.startswith("redirect="):
            redirect = body.split("=", 1)[1]
            continue
        if low.startswith("exp="):
            continue
        matched = False
        mech = low.split(":", 1)[0].split("/", 1)[0]
        if mech == "all":
            matched = True
        elif mech in ("ip4", "ip6"):
            try:
                spec = low.split(":", 1)[1]
                if "/" in spec:
                    net = ipaddress.ip_network(spec, strict=False)
                    matched = ip in net
                else:
                    matched = ipaddress.ip_address(spec) == ip
            except Exception:
                matched = False
        elif mech in ("a", "mx"):
            lookups.append(body)
            if len(lookups) > 10:
                return "permerror", "more than 10 DNS lookups", rec
            target = domain
            if ":" in body:
                target = body.split(":", 1)[1].split("/", 1)[0].lower()
                if target.endswith("."):
                    target = target[:-1]
            elif "/" in body:
                target = domain
            names = [target]
            if mech == "mx":
                lookups.extend(_mx_hosts(target))
                names = _mx_hosts(target)
            for n in names:
                if _a_or_aaaa(n, ip):
                    matched = True
                    break
        elif mech == "include":
            lookups.append(body)
            if len(lookups) > 10:
                return "permerror", "more than 10 DNS lookups", rec
            inc = body.split(":", 1)[1].lower() if ":" in body else ""
            res, _, _ = _spf_eval(inc, ip, sender, lookups, depth + 1)
            if res == "pass":
                matched = True
            elif res in ("temperror", "permerror"):
                return res, "include error " + inc, rec
        elif mech == "exists":
            lookups.append(body)
            if len(lookups) > 10:
                return "permerror", "more than 10 DNS lookups", rec
            spec = body.split(":", 1)[1] if ":" in body else ""
            target = _spf_expand(spec, ip, sender, domain).rstrip(".")
            if target and _a_exists(target):
                matched = True
        elif mech == "ptr":
            continue
        if matched:
            if qual == "+":
                return "pass", body, rec
            if qual == "-":
                return "fail", body, rec
            if qual == "~":
                return "softfail", body, rec
            return "neutral", body, rec
    if redirect:
        lookups.append(redirect)
        if len(lookups) > 10:
            return "permerror", "more than 10 DNS lookups", rec
        return _spf_eval(redirect.lower(), ip, sender, lookups, depth + 1)
    return "neutral", "no mechanism matched", rec


def check_spf(sender_ip: str, mail_from: str, helo_domain: str = "") -> dict:
    domain = (mail_from or "").rsplit("@", 1)[-1].lower().strip() if "@" in (mail_from or "") else (helo_domain or "").lower()
    out = {"result": "none", "domain": domain, "record": "", "detail": "no sender IP to check", "checked_ip": sender_ip or ""}
    if not sender_ip:
        return out
    try:
        ip = ipaddress.ip_address(sender_ip)
    except ValueError:
        return out
    if not domain:
        return out
    lookups: list[str] = []
    try:
        result, matched, rec = _spf_eval(domain, ip, mail_from or "", lookups)
    except Exception:
        result, matched, rec = "temperror", "DNS error", spf_record(domain)
    out.update({"result": result, "record": rec, "detail": matched})
    return out


def parse_dkim_tag(header: str, tag: str) -> str:
    m = re.search(r"(?:^|;)\s*" + re.escape(tag) + r"\s*=\s*([^;]+)", header or "")
    return m.group(1).strip() if m else ""


def check_dkim(raw: bytes, dkim_headers: list[str]) -> dict:
    if not dkim_headers:
        return {"status": "none", "domain": "", "selector": "", "detail": "No DKIM signature", "signatures": 0}
    hdr = dkim_headers[0]
    domain = parse_dkim_tag(hdr, "d").lower()
    selector = parse_dkim_tag(hdr, "s").lower()
    expires = parse_dkim_tag(hdr, "x")
    out = {"status": "fail", "domain": domain, "selector": selector, "detail": "", "signatures": len(dkim_headers)}

    def dnsfunc(name, timeout=5):
        if isinstance(name, bytes):
            name = name.decode()
        recs = _txt(name.rstrip(".").lower())
        return recs[0].encode() if recs else b""

    try:
        d = dkim.DKIM(raw)
        ok = d.verify(dnsfunc=dnsfunc)
        out["status"] = "pass" if ok else "fail"
        out["detail"] = "Signature verified" if ok else "Signature does not match the message"
    except dkim.ValidationError as e:
        msg = str(e).lower()
        if "x= value is past" in msg or "expired" in msg:
            out["status"] = "expired"
            out["detail"] = "Signature has expired"
            if expires:
                try:
                    out["expired_at"] = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(int(expires)))
                except Exception:
                    pass
        elif "key not found" in msg or "public key" in msg:
            out["status"] = "fail"
            out["detail"] = "Public key for this signature is not in DNS"
        else:
            out["status"] = "fail"
            out["detail"] = "Signature is not valid: " + str(e)[:120]
    except Exception as e:
        out["status"] = "fail"
        out["detail"] = "Could not verify signature: " + type(e).__name__
    return out


def dmarc_record(domain: str) -> tuple[str, str]:
    for candidate in (domain, ".".join(domain.split(".")[-2:])):
        for txt in _txt("_dmarc." + candidate):
            if txt.strip().lower().startswith("v=dmarc1"):
                return candidate, txt.strip()
    return "", ""


def _tags(rec: str) -> dict:
    out = {}
    for part in rec.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip().lower()] = v.strip()
    return out


def check_dmarc(from_domain: str, spf: dict, dkim_res: dict) -> dict:
    out = {"found": False, "record": "", "policy": "", "domain": "", "aligned_spf": False, "aligned_dkim": False, "pass": False, "detail": "", "rua": ""}
    if not from_domain:
        out["detail"] = "No From domain"
        return out
    dom, rec = dmarc_record(from_domain)
    out["domain"] = dom or from_domain
    out["record"] = rec
    if not rec:
        out["detail"] = "No DMARC record. Anyone can spoof this domain by email."
        return out
    tags = _tags(rec)
    out["found"] = True
    out["policy"] = (tags.get("p", "") or "").lower()
    out["rua"] = tags.get("rua", "")
    strict_dkim = tags.get("adkim", "r").lower() == "s"
    strict_spf = tags.get("aspf", "r").lower() == "s"
    spf_dom = spf.get("domain", "")
    spf_aligned = False
    if spf.get("result") == "pass" and spf_dom:
        spf_aligned = (spf_dom == from_domain) if strict_spf else same_org(spf_dom, from_domain)
    dkim_dom = dkim_res.get("domain", "")
    dkim_aligned = False
    if dkim_res.get("status") == "pass" and dkim_dom:
        dkim_aligned = (dkim_dom == from_domain) if strict_dkim else same_org(dkim_dom, from_domain)
    passed = spf_aligned or dkim_aligned
    out["aligned_spf"] = spf_aligned
    out["aligned_dkim"] = dkim_aligned
    out["pass"] = passed
    if passed:
        out["detail"] = "DMARC passed"
    else:
        out["detail"] = "DMARC failed (policy p=%s)" % (out["policy"] or "none")
    return out


def auth_results_summary(auth_results: str) -> dict:
    """Read what the receiving server already recorded, when the headers carry it."""
    text = (auth_results or "").lower()
    out = {}
    for k in ("spf", "dkim", "dmarc"):
        m = re.search(r"\b" + k + r"=([a-z]+)", text)
        if m:
            out[k] = m.group(1)
    return out

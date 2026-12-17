"""Domain security check: email DNS records, TLS certificate and browser headers.

The check reads public DNS and one public HTTPS page. It never sends a form,
never logs in and never scans ports.
"""
from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import time
from urllib.parse import urljoin, urlsplit

import dns.exception
import dns.resolver
import httpx

from . import config, dnsauth

_resolver = dns.resolver.Resolver()
_resolver.lifetime = config.DNS_TIMEOUT
_resolver.timeout = config.DNS_TIMEOUT

COMMON_DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "s1", "mail", "dkim")
USER_AGENT = "Hold-DomainCheck/1.0"
MAX_REDIRECTS = 4


def _finding(severity: str, code: str, title: str, detail: str, advice: str) -> dict:
    return {"severity": severity, "code": code, "title": title, "detail": detail, "advice": advice}


def clean_domain(value: str) -> str:
    raw = (value or "").strip().lower()
    if not raw:
        return ""
    if "://" not in raw:
        raw = "//" + raw
    try:
        parts = urlsplit(raw)
        host = (parts.hostname or "").strip(".").lower()
    except Exception:
        return ""
    if not host or len(host) > 253:
        return ""
    if any(ch in host for ch in "/\\@ "):
        return ""
    try:
        host = host.encode("idna").decode("ascii")
    except Exception:
        return ""
    if not re.fullmatch(r"(?=.{4,253})(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", host):
        return ""
    return host


def _clean_selector(value: str) -> str:
    sel = (value or "").strip().lower().rstrip(".")
    return sel if re.fullmatch(r"[a-z0-9](?:[a-z0-9._-]{0,60})", sel) else ""


def _txt(name: str) -> list[str]:
    try:
        ans = _resolver.resolve(name, "TXT")
        return [b"".join(r.strings).decode("utf-8", errors="replace").strip() for r in ans]
    except Exception:
        return []


def _mx(domain: str) -> list[str]:
    try:
        ans = _resolver.resolve(domain, "MX")
        rows = sorted((int(getattr(r, "preference", 0) or 0), str(r.exchange).rstrip(".").lower()) for r in ans)
        return [host for _, host in rows if host]
    except Exception:
        return []


def _host_ips(domain: str) -> list[str]:
    out: list[str] = []
    for rdtype in ("A", "AAAA"):
        try:
            ans = _resolver.resolve(domain, rdtype)
            for r in ans:
                out.append(str(r))
        except Exception:
            continue
    return out


def _public_url(url: str) -> bool:
    try:
        parts = urlsplit(url)
    except Exception:
        return False
    if parts.scheme not in ("http", "https") or parts.username or parts.password:
        return False
    try:
        port = parts.port
    except ValueError:
        return False
    if port not in (None, 80, 443):
        return False
    host = (parts.hostname or "").lower().strip(".")
    if not host:
        return False
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except Exception:
        return False
    if not infos:
        return False
    for info in infos:
        addr = str(info[4][0]).split("%")[0]
        try:
            if not ipaddress.ip_address(addr).is_global:
                return False
        except ValueError:
            return False
    return True


def _name_parts(cert: dict, field: str) -> str:
    values = []
    for rdn in cert.get(field, ()) or ():
        for key, value in rdn:
            if key in ("commonName", "organizationName"):
                values.append(value)
    return ", ".join(values)


def check_tls(domain: str, timeout: float = 5.0) -> dict:
    out = {"ok": False, "error": "", "issuer": "", "subject": "", "not_before": "", "not_after": "",
           "days_left": None, "protocol": ""}
    context = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as tls:
                out["protocol"] = tls.version() or ""
                cert = tls.getpeercert()
    except ssl.SSLCertVerificationError:
        out["error"] = "The certificate is not valid for this domain."
        return out
    except Exception as exc:
        out["error"] = "Could not open HTTPS on port 443: %s" % type(exc).__name__
        return out
    if not cert:
        out["error"] = "No certificate was returned."
        return out
    out["ok"] = True
    out["issuer"] = _name_parts(cert, "issuer")
    out["subject"] = _name_parts(cert, "subject")
    out["not_before"] = cert.get("notBefore", "") or ""
    out["not_after"] = cert.get("notAfter", "") or ""
    try:
        expires = ssl.cert_time_to_seconds(out["not_after"])
        out["days_left"] = int((expires - time.time()) // 86400)
    except Exception:
        out["days_left"] = None
    return out


def check_headers(domain: str, timeout: float = 6.0) -> dict:
    out = {"ok": False, "error": "", "url": "", "status": 0, "headers": {}, "redirects": 0}
    current = "https://" + domain
    headers = {"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"}
    try:
        with httpx.Client(follow_redirects=False, timeout=httpx.Timeout(timeout, connect=3.0), headers=headers) as client:
            for hop in range(MAX_REDIRECTS + 1):
                if not _public_url(current):
                    out["error"] = "The site redirected to a private or unsafe address."
                    return out
                with client.stream("GET", current) as resp:
                    if resp.status_code in (301, 302, 303, 307, 308) and resp.headers.get("location"):
                        if hop >= MAX_REDIRECTS:
                            out["error"] = "The site redirected too many times."
                            return out
                        current = urljoin(current, resp.headers["location"])
                        out["redirects"] += 1
                        continue
                    out["ok"] = True
                    out["url"] = str(resp.url)[:300]
                    out["status"] = int(resp.status_code)
                    out["headers"] = {k.lower(): v for k, v in resp.headers.items()}
                    return out
    except Exception as exc:
        out["error"] = "Could not read the web page headers: %s" % type(exc).__name__
    out["error"] = out["error"] or "Could not read the web page headers."
    return out


def _spf_checks(domain: str, findings: list[dict]) -> dict:
    record = dnsauth.spf_record(domain) or ""
    if not record:
        findings.append(_finding(
            "medium", "spf_missing", "SPF is missing",
            "This domain has no SPF record. Mail servers cannot tell which computers may send mail for it.",
            "Add one SPF TXT record with only your real senders, and end it with -all."))
        return {"key": "spf", "label": "SPF", "status": "none", "headline": "No SPF record",
                "detail": "Add an SPF record for your real senders.", "record": ""}
    low = record.lower()
    terms = low.split()[1:]
    lookups = sum(1 for t in terms if re.match(r"^[+~?-]?(include|a|mx|ptr|exists|redirect)[:=/]", t))
    if "+all" in terms or re.search(r"(^|\s)\+all(\s|$)", low):
        findings.append(_finding(
            "high", "spf_allow_all", "SPF lets any server send mail as this domain",
            "The SPF record contains +all. Any computer on the internet is allowed to send mail as %s." % domain,
            "Replace +all with -all. List only the servers that really send your mail."))
        return {"key": "spf", "label": "SPF", "status": "fail", "headline": "Any server can send mail",
                "detail": "The record contains +all, which allows anyone to send as your domain.", "record": record}
    if "?all" in terms:
        findings.append(_finding(
            "medium", "spf_neutral_all", "SPF does not block unknown senders",
            "The SPF record ends with ?all. It marks unknown senders as neutral and does not ask receivers to reject them.",
            "Change ?all to -all after you confirm that your real senders pass SPF."))
        return {"key": "spf", "label": "SPF", "status": "warn", "headline": "Unknown senders are not blocked",
                "detail": "The record ends with ?all.", "record": record}
    if lookups > 10:
        findings.append(_finding(
            "medium", "spf_lookup_limit", "SPF uses too many DNS lookups",
            "The SPF record asks mail servers to do more than 10 DNS lookups. Receivers may return a permanent error.",
            "Reduce includes, a, mx, ptr and exists terms until the record stays within 10 lookups."))
        return {"key": "spf", "label": "SPF", "status": "warn", "headline": "Too many DNS lookups",
                "detail": "SPF allows at most 10 DNS lookups.", "record": record}
    if "~all" in terms:
        findings.append(_finding(
            "low", "spf_softfail", "SPF uses soft fail",
            "The SPF record ends with ~all. Mail from unknown servers may still land in the inbox.",
            "Change ~all to -all after you test that all real senders pass SPF."))
        return {"key": "spf", "label": "SPF", "status": "warn", "headline": "Soft fail policy",
                "detail": "The record ends with ~all.", "record": record}
    if not any(t.endswith("all") for t in terms):
        findings.append(_finding(
            "medium", "spf_no_all", "SPF has no all rule",
            "The SPF record has no all rule, so receivers get no clear answer for unknown senders.",
            "End the record with -all after you list your real senders."))
        return {"key": "spf", "label": "SPF", "status": "warn", "headline": "No all rule",
                "detail": "Add -all to the end of the record.", "record": record}
    return {"key": "spf", "label": "SPF", "status": "pass", "headline": "Allowed senders are listed",
            "detail": "SPF ends with -all and stays within the DNS lookup limit.", "record": record}


def _dkim_checks(domain: str, selector: str, findings: list[dict]) -> dict:
    candidates = [selector] if selector else list(COMMON_DKIM_SELECTORS)
    for sel in candidates:
        records = _txt(sel + "._domainkey." + domain)
        for rec in records:
            low = rec.lower().replace(" ", "")
            if "p=" not in low:
                continue
            key = low.split("p=", 1)[1].split(";", 1)[0]
            if not key:
                if selector:
                    findings.append(_finding(
                        "medium", "dkim_revoked", "DKIM key is empty",
                        "The DKIM record for selector %s has an empty key. Mail signed with it will fail." % sel,
                        "Publish a current public key for this selector or remove the unused selector."))
                    return {"key": "dkim", "label": "DKIM", "status": "warn", "headline": "Key is empty",
                            "detail": "Selector %s has an empty public key." % sel, "record": rec, "selector": sel}
                continue
            return {"key": "dkim", "label": "DKIM", "status": "pass", "headline": "DKIM key found",
                    "detail": "Selector %s has a public key." % sel, "record": rec, "selector": sel}
    if selector:
        findings.append(_finding(
            "medium", "dkim_missing", "DKIM key not found",
            "No DKIM public key was found at %s._domainkey.%s." % (selector, domain),
            "Check the selector name with your mail provider, then publish the correct DKIM record."))
        return {"key": "dkim", "label": "DKIM", "status": "fail", "headline": "No key for this selector",
                "detail": "No TXT record found for %s._domainkey.%s." % (selector, domain), "record": "", "selector": selector}
    return {"key": "dkim", "label": "DKIM", "status": "info", "headline": "Selector not known",
            "detail": "No common DKIM selector matched. Add your selector if you know it.", "record": "", "selector": ""}


def _dmarc_checks(domain: str, findings: list[dict]) -> dict:
    dom, record = dnsauth.dmarc_record(domain)
    if not record:
        findings.append(_finding(
            "high", "dmarc_missing", "DMARC is missing",
            "This domain has no DMARC record. Anyone can send mail as %s and receivers have no rule to block it." % domain,
            "Add a TXT record at _dmarc.%s with v=DMARC1; p=quarantine or p=reject; rua=mailto:you@yourdomain." % domain))
        return {"key": "dmarc", "label": "DMARC", "status": "none", "headline": "No DMARC record",
                "detail": "Add DMARC so receivers can block spoofed mail.", "record": ""}
    tags = dnsauth._tags(record)
    policy = (tags.get("p", "") or "").lower()
    pct = tags.get("pct", "100")
    if policy == "none":
        findings.append(_finding(
            "medium", "dmarc_none", "DMARC policy is none",
            "DMARC exists but p=none only asks receivers to report spoofed mail. It does not block it.",
            "Move to p=quarantine, check your reports, then move to p=reject."))
        return {"key": "dmarc", "label": "DMARC", "status": "warn", "headline": "Reports only (p=none)",
                "detail": "Receivers do not block spoofed mail under p=none.", "record": record}
    if policy not in ("quarantine", "reject"):
        findings.append(_finding(
            "medium", "dmarc_policy_missing", "DMARC policy is missing or unknown",
            "The DMARC record does not have a valid p= policy. Receivers cannot apply a clear rule.",
            "Set p=quarantine or p=reject in the DMARC record."))
        return {"key": "dmarc", "label": "DMARC", "status": "warn", "headline": "Policy is not clear",
                "detail": "The DMARC record needs p=quarantine or p=reject.", "record": record}
    try:
        if int(pct) < 100:
            findings.append(_finding(
                "low", "dmarc_partial", "DMARC only applies to part of your mail",
                "DMARC has pct=%s, so the policy is not applied to all messages." % pct,
                "Raise pct to 100 after you check that all real senders pass DMARC."))
    except ValueError:
        pass
    return {"key": "dmarc", "label": "DMARC", "status": "pass" if policy == "reject" else "warn",
            "headline": "Policy is %s" % policy, "detail": "DMARC policy is %s." % policy, "record": record}


def _header_checks(headers: dict, findings: list[dict]) -> list[dict]:
    checks = []
    hsts = (headers.get("strict-transport-security") or "").strip()
    if not hsts:
        findings.append(_finding(
            "medium", "hsts_missing", "HSTS is missing",
            "Browsers can be tricked into using an insecure HTTP connection to this site.",
            "Add Strict-Transport-Security with max-age of at least 15552000."))
        checks.append({"key": "hsts", "label": "HSTS", "status": "none", "headline": "No HSTS header",
                       "detail": "Browsers may try HTTP first.", "record": ""})
    else:
        m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
        age = int(m.group(1)) if m else 0
        if age < 15552000:
            findings.append(_finding(
                "low", "hsts_short", "HSTS max-age is short",
                "The HSTS header has max-age=%s. Use at least 15552000 (180 days)." % (age or "0"),
                "Set max-age to 31536000 after you confirm HTTPS works on every subdomain."))
            checks.append({"key": "hsts", "label": "HSTS", "status": "warn", "headline": "Short HSTS age",
                           "detail": "max-age is below 180 days.", "record": hsts})
        else:
            checks.append({"key": "hsts", "label": "HSTS", "status": "pass", "headline": "HSTS is on",
                           "detail": "Browsers will use HTTPS only.", "record": hsts})
    csp = (headers.get("content-security-policy") or "").strip()
    if not csp:
        findings.append(_finding(
            "medium", "csp_missing", "Content-Security-Policy is missing",
            "The site does not tell the browser which scripts and frames it may load. This makes script injection attacks easier.",
            "Add a Content-Security-Policy that allows only the scripts and frames the site needs."))
        checks.append({"key": "csp", "label": "CSP", "status": "none", "headline": "No CSP header",
                       "detail": "The browser has no script and frame limits.", "record": ""})
    else:
        checks.append({"key": "csp", "label": "CSP", "status": "pass", "headline": "CSP is on",
                       "detail": "The site sets script and frame limits.", "record": csp[:240]})
    xfo = (headers.get("x-frame-options") or "").strip()
    if not xfo and "frame-ancestors" not in csp.lower():
        findings.append(_finding(
            "medium", "frame_protection_missing", "Clickjacking protection is missing",
            "The site does not block other sites from putting it inside a frame.",
            "Add X-Frame-Options: DENY or frame-ancestors 'none' in the CSP."))
        checks.append({"key": "frames", "label": "Frame protection", "status": "none", "headline": "No frame protection",
                       "detail": "Another site can frame this page.", "record": ""})
    else:
        checks.append({"key": "frames", "label": "Frame protection", "status": "pass", "headline": "Frame protection is on",
                       "detail": "Other sites cannot frame this page.", "record": xfo or "frame-ancestors"})
    xcto = (headers.get("x-content-type-options") or "").strip()
    if not xcto or "nosniff" not in xcto.lower():
        findings.append(_finding(
            "low", "xcto_missing", "X-Content-Type-Options is missing",
            "Browsers may guess a file type and run content in a way the site did not plan.",
            "Add X-Content-Type-Options: nosniff."))
        checks.append({"key": "xcto", "label": "MIME sniffing", "status": "none", "headline": "MIME sniffing is open",
                       "detail": "Add X-Content-Type-Options: nosniff.", "record": xcto})
    else:
        checks.append({"key": "xcto", "label": "MIME sniffing", "status": "pass", "headline": "MIME sniffing is off",
                       "detail": "X-Content-Type-Options: nosniff is set.", "record": xcto})
    ref = (headers.get("referrer-policy") or "").strip()
    if not ref:
        findings.append(_finding(
            "low", "referrer_missing", "Referrer-Policy is missing",
            "The site may send full page addresses to other sites when a user clicks a link.",
            "Add Referrer-Policy: strict-origin-when-cross-origin."))
        checks.append({"key": "referrer", "label": "Referrer policy", "status": "none", "headline": "No Referrer-Policy",
                       "detail": "Full page addresses may leak on links.", "record": ""})
    else:
        checks.append({"key": "referrer", "label": "Referrer policy", "status": "pass", "headline": "Referrer policy is set",
                       "detail": "The site sets a referrer policy.", "record": ref})
    return checks


def check_domain(value: str, selector: str = "") -> dict:
    domain = clean_domain(value)
    checked_at = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
    if not domain:
        return {"ok": False, "domain": "", "error": "Enter a domain name like example.com.", "checked_at": checked_at,
                "findings": [], "checks": [], "verdict": "", "score": 0, "headline": "", "summary": [],
                "records": {}, "tls": {}, "headers": {}}
    sel = _clean_selector(selector)
    findings: list[dict] = []
    checks: list[dict] = []

    checks.append(_spf_checks(domain, findings))
    checks.append(_dkim_checks(domain, sel, findings))
    checks.append(_dmarc_checks(domain, findings))

    mx = _mx(domain)
    if not mx:
        findings.append(_finding(
            "low", "mx_missing", "No MX record found",
            "This domain cannot receive email. If the domain only hosts a website, you can ignore this.",
            "Add MX records from your mail provider if this domain should receive mail."))
        checks.append({"key": "mx", "label": "MX mail routing", "status": "none", "headline": "No MX record",
                       "detail": "The domain cannot receive mail.", "record": ""})
    else:
        checks.append({"key": "mx", "label": "MX mail routing", "status": "pass", "headline": "Mail server found",
                       "detail": "Found %d MX record(s)." % len(mx), "record": ", ".join(mx[:5])})

    ips = _host_ips(domain)
    public_ips = []
    unsafe = False
    for value_ip in ips:
        try:
            ip = ipaddress.ip_address(value_ip)
            if ip.is_global:
                public_ips.append(value_ip)
            else:
                unsafe = True
        except ValueError:
            continue
    if unsafe:
        findings.append(_finding(
            "high", "dns_private", "Domain points to a private address",
            "This domain resolves to a local or private network address. Hold does not connect to private addresses.",
            "Use a public address for this domain."))
        checks.append({"key": "tls", "label": "HTTPS and TLS", "status": "fail", "headline": "Not checked",
                       "detail": "The domain points to a private address.", "record": ""})
        tls = {"ok": False, "error": "Private address"}
        header_info = {"ok": False, "error": "Private address", "headers": {}}
    elif not public_ips:
        checks.append({"key": "tls", "label": "HTTPS and TLS", "status": "skipped", "headline": "No website address",
                       "detail": "The domain has no public A or AAAA record, so there is no website to check.", "record": ""})
        tls = {"ok": False, "error": "No public website address"}
        header_info = {"ok": False, "error": "No public website address", "headers": {}}
    else:
        tls = check_tls(domain)
        if not tls.get("ok"):
            findings.append(_finding(
                "high", "tls_invalid", "HTTPS certificate check failed",
                tls.get("error") or "The site does not present a valid certificate for this domain.",
                "Use a valid certificate for this domain and renew it before it expires."))
            checks.append({"key": "tls", "label": "HTTPS and TLS", "status": "fail", "headline": "HTTPS is not trusted",
                           "detail": tls.get("error") or "The certificate is not valid.", "record": ""})
            header_info = {"ok": False, "error": "HTTPS failed", "headers": {}}
        else:
            days = tls.get("days_left")
            record = "Issuer: %s · Expires: %s (%s days) · %s" % (
                tls.get("issuer", "") or "unknown", tls.get("not_after", "") or "unknown",
                days if days is not None else "?", tls.get("protocol", "") or "")
            if days is not None and days < 0:
                findings.append(_finding(
                    "high", "tls_expired", "TLS certificate has expired",
                    "The certificate for %s expired %d days ago." % (domain, abs(days)),
                    "Renew the certificate now."))
                checks.append({"key": "tls", "label": "HTTPS and TLS", "status": "fail", "headline": "Certificate expired",
                               "detail": "The certificate has expired.", "record": record})
            elif days is not None and days <= 14:
                findings.append(_finding(
                    "high", "tls_expiring", "TLS certificate expires soon",
                    "The certificate for %s expires in %d days." % (domain, days),
                    "Renew the certificate now and check that auto-renew is working."))
                checks.append({"key": "tls", "label": "HTTPS and TLS", "status": "warn", "headline": "Certificate expires in %d days" % days,
                               "detail": "Renew the certificate now.", "record": record})
            elif days is not None and days <= 30:
                findings.append(_finding(
                    "medium", "tls_expiring", "TLS certificate expires in %d days" % days,
                    "The certificate for %s expires on %s." % (domain, tls.get("not_after", "")),
                    "Renew the certificate before it expires."))
                checks.append({"key": "tls", "label": "HTTPS and TLS", "status": "warn", "headline": "Certificate expires in %d days" % days,
                               "detail": "Renew the certificate before it expires.", "record": record})
            else:
                checks.append({"key": "tls", "label": "HTTPS and TLS", "status": "pass", "headline": "Certificate is valid",
                               "detail": "Certificate is valid for %s days." % (days if days is not None else "unknown"),
                               "record": record})
            header_info = check_headers(domain)
            if not header_info.get("ok"):
                findings.append(_finding(
                    "low", "headers_unreadable", "Could not read website headers",
                    header_info.get("error") or "The HTTPS page did not answer.",
                    "Check that the website loads in a browser, then run the check again."))
                checks.append({"key": "headers", "label": "Browser headers", "status": "skipped", "headline": "Headers not read",
                               "detail": header_info.get("error") or "The page did not answer.", "record": ""})
            else:
                checks.extend(_header_checks(header_info.get("headers") or {}, findings))

    order = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda f: order.get(f.get("severity", ""), 3))
    score = min(100, sum({"high": 35, "medium": 15, "low": 5}.get(f.get("severity", ""), 0) for f in findings))
    if any(f["severity"] == "high" for f in findings) or score >= 60:
        verdict = "HOLD"
    elif findings:
        verdict = "CHECK"
    else:
        verdict = "OK"
    if verdict == "HOLD":
        headline = "Fix the high-risk gaps on %s." % domain
    elif verdict == "CHECK":
        headline = "%s has security gaps to fix." % domain
    else:
        headline = "%s passed the main domain checks." % domain
    passed = sum(1 for c in checks if c.get("status") == "pass")
    summary = ["%d checks passed, %d issue(s) found." % (passed, len(findings))]
    dm = next((c for c in checks if c.get("key") == "dmarc"), None)
    if dm:
        summary.append("DMARC: %s." % dm.get("headline", ""))
    if tls.get("ok"):
        summary.append("HTTPS certificate: valid for %s days." % (tls.get("days_left") if tls.get("days_left") is not None else "unknown"))
    elif public_ips and not unsafe:
        summary.append("HTTPS certificate: %s." % (tls.get("error") or "not valid"))
    return {
        "ok": True, "domain": domain, "selector": sel, "checked_at": checked_at,
        "verdict": verdict, "score": score, "headline": headline, "summary": summary,
        "findings": findings, "checks": checks,
        "records": {"spf": dnsauth.spf_record(domain) or "", "mx": mx},
        "tls": tls, "headers": header_info,
    }

"""Look at what a link really opens, without running it.

Hold reads a small part of the response as data. It never runs scripts, never
executes a downloaded file and never sends the email anywhere. Private network
addresses and odd ports are blocked so a link cannot probe the server itself.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import unquote, urljoin, urlsplit

import httpx

from .domains import same_org
from .filescan import scan_attachment

MAX_BYTES = 2_000_000
MAX_REDIRECTS = 4
TIMEOUT = 4.0
HTML_LIMIT = 600_000
USER_AGENT = "Hold-LinkInspector/1.0"

DOC_EXTS = (".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx")
RISKY_EXTS = (".exe", ".scr", ".bat", ".cmd", ".js", ".jse", ".vbs", ".ps1", ".lnk",
              ".hta", ".iso", ".img", ".msi", ".jar", ".docm", ".xlsm", ".html", ".htm",
              ".zip", ".rar", ".7z")
PROMISED_EXTS = tuple(e for e in DOC_EXTS + RISKY_EXTS if e not in (".html", ".htm"))

MAGIC = (
    (b"%PDF", ".pdf"),
    (b"PK\x03\x04", ".zip"),
    (b"MZ", ".exe"),
    (b"\x7fELF", ".bin"),
    (b"\xd0\xcf\x11\xe0", ".doc"),
    (b"Rar!", ".rar"),
    (b"7z\xbc\xaf\x27\x1c", ".7z"),
)

KNOWN_LOGIN_DOMAINS = (
    "accounts.google.com", "login.microsoftonline.com", "login.live.com",
    "okta.com", "auth0.com", "onelogin.com", "duosecurity.com",
    "docusign.com", "docusign.net", "adobesign.com", "paypal.com", "stripe.com",
    "messenger.com", "m.me",
)
KNOWN_VIEWER_DOMAINS = (
    "drive.google.com", "docs.google.com", "sharepoint.com", "docusign.com",
    "docusign.net", "adobesign.com", "dropbox.com", "box.com", "1drv.ms",
    "onedrive.live.com", "amazon.com",
)


def _finding(severity: str, code: str, title: str, detail: str, advice: str) -> dict:
    return {"severity": severity, "code": code, "title": title, "detail": detail, "advice": advice}


def _public_host(host: str) -> bool:
    host = (host or "").rstrip(".").lower()
    if not host or host in ("localhost", "localhost.localdomain"):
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
            ip = ipaddress.ip_address(addr)
        except ValueError:
            return False
        if not ip.is_global:
            return False
    return True


def _safe_url(url: str) -> bool:
    try:
        u = urlsplit(url)
    except Exception:
        return False
    if u.scheme not in ("http", "https"):
        return False
    if u.username or u.password:
        return False
    try:
        port = u.port
    except ValueError:
        return False
    if port not in (None, 80, 443):
        return False
    host = u.hostname or ""
    return _public_host(host)


def _ext(name: str) -> str:
    n = (name or "").lower().strip()
    return "." + n.rsplit(".", 1)[-1] if "." in n else ""


def _infer_ext(content_type: str, body: bytes) -> str:
    ctype = (content_type or "").lower()
    for magic, ext in MAGIC:
        if body.startswith(magic):
            return ext
    if "pdf" in ctype:
        return ".pdf"
    if "html" in ctype:
        return ".html"
    if "zip" in ctype:
        return ".zip"
    if "rar" in ctype:
        return ".rar"
    if "7z" in ctype:
        return ".7z"
    if "msword" in ctype:
        return ".doc"
    if "wordprocessingml" in ctype:
        return ".docx"
    if "excel" in ctype or "spreadsheet" in ctype:
        return ".xlsx"
    if "powerpoint" in ctype or "presentation" in ctype:
        return ".pptx"
    if "executable" in ctype or "x-msdownload" in ctype or "x-dosexec" in ctype:
        return ".exe"
    return ""


def _filename(final_url: str, headers: dict, content_type: str, body: bytes) -> str:
    cd = headers.get("content-disposition", "")
    m = re.search(r"filename\*\s*=\s*([^']*)'[^']*'([^;]+)", cd, re.I)
    if m:
        name = unquote(m.group(2).strip().strip('"'))
        if name:
            return name
    m = re.search(r'filename\s*=\s*"?([^";]+)"?', cd, re.I)
    if m:
        name = m.group(1).strip()
        if name:
            return name
    path = unquote(urlsplit(final_url).path)
    name = path.rsplit("/", 1)[-1] or "download"
    if not _ext(name):
        inferred = _infer_ext(content_type, body)
        if inferred:
            return name + inferred
    return name


def _default_fetch(url: str) -> dict:
    """Fetch one hop with no redirect following and read at most MAX_BYTES."""
    if not _safe_url(url):
        raise ValueError("blocked non-public or unsafe address")
    with httpx.Client(follow_redirects=False, timeout=httpx.Timeout(TIMEOUT, connect=2.0),
                      headers={"User-Agent": USER_AGENT, "Accept": "*/*"}) as client:
        with client.stream("GET", url) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            chunks = []
            total = 0
            ctype = headers.get("content-type", "").lower()
            limit = HTML_LIMIT if "text/html" in ctype else MAX_BYTES
            for chunk in resp.iter_bytes():
                if not chunk:
                    continue
                chunks.append(chunk)
                total += len(chunk)
                if total >= limit:
                    break
            body = b"".join(chunks)[:limit]
            return {"status": resp.status_code, "headers": headers, "body": body,
                    "truncated": total >= limit}


def _looks_html(content_type: str, body: bytes) -> bool:
    if "text/html" in (content_type or "").lower() or "application/xhtml" in (content_type or "").lower():
        return True
    head = body[:600].lstrip().lower()
    return head.startswith(b"<!doctype html") or head.startswith(b"<html")


def _html_text(body: bytes) -> str:
    return body[:HTML_LIMIT].decode("utf-8", errors="ignore").lower()


def _has_domain(final_dom: str, domains) -> bool:
    final_dom = (final_dom or "").lower().strip(".")
    return any(final_dom == b or final_dom.endswith("." + b) for b in domains)


def _same_or_known(final_dom: str, sender_domain: str) -> bool:
    final_dom = (final_dom or "").lower().strip(".")
    if sender_domain and same_org(final_dom, sender_domain):
        return True
    return _has_domain(final_dom, KNOWN_LOGIN_DOMAINS)


def inspect_link(url: str, text: str = "", sender_domain: str = "", fetch=None, passwords: list[str] | None = None) -> dict:
    """Read what a link opens and return findings. Never raises to the caller."""
    fetch = fetch or _default_fetch
    result = {"url": url[:300], "final_url": "", "checked": False, "findings": [],
              "filename": "", "content_type": "", "note": ""}
    try:
        current = url
        resp = None
        for _ in range(MAX_REDIRECTS + 1):
            if not _safe_url(current):
                result["note"] = "Address is not a public web address."
                return result
            resp = fetch(current)
            status = int(resp.get("status", 0))
            headers = {k.lower(): v for k, v in (resp.get("headers") or {}).items()}
            if status in (301, 302, 303, 307, 308) and headers.get("location"):
                current = urljoin(current, headers["location"])
                continue
            break
        if resp is None:
            return result
        status = int(resp.get("status", 0))
        headers = {k.lower(): v for k, v in (resp.get("headers") or {}).items()}
        body = resp.get("body") or b""
        truncated = bool(resp.get("truncated"))
        result["final_url"] = current[:300]
        result["checked"] = True
        if status >= 400:
            result["note"] = "Link returned HTTP %s." % status
            return result
        ctype = headers.get("content-type", "").split(";")[0].strip().lower()
        result["content_type"] = ctype
        label_ext = _ext(re.sub(r"[?#].*$", "", url))
        from_text = _ext((text or "").strip())
        promised = from_text if from_text in PROMISED_EXTS else ""
        if not promised:
            promised = label_ext if label_ext in PROMISED_EXTS else ""

        if _looks_html(ctype, body) and not (body.startswith(b"%PDF") or body.startswith(b"PK")):
            final_dom = (urlsplit(current).hostname or "").lower()
            cd_name = _filename(current, headers, ctype, body)
            cd_ext = _ext(cd_name)
            if not promised and cd_ext in PROMISED_EXTS:
                promised = cd_ext
            known_viewer = _has_domain(final_dom, KNOWN_VIEWER_DOMAINS)
            if known_viewer:
                result["note"] = "Document viewer page on a known service."
                return result
            if promised:
                result["findings"].append(_finding(
                    "high", "link_fake_file", "The link promises a file but opens a web page",
                    "The link says %s but it opens a web page on %s." % (promised.lstrip(".").upper(), final_dom),
                    "Do not click. Keep the email as evidence and report it."))
            page = _html_text(body)
            has_password = bool(re.search(r'<input[^>]{0,300}type\s*=\s*["\']?password', page, re.I) or
                                re.search(r'<input[^>]{0,300}name\s*=\s*["\']?passw', page, re.I))
            if has_password and not _same_or_known(final_dom, sender_domain):
                result["findings"].append(_finding(
                    "medium", "link_login_page", "The link opens a page that asks for a password",
                    "The page on %s asks for a password, but it is not the sender's normal domain." % final_dom,
                    "Do not type a password there. Open the site by typing its address yourself."))
            return result

        name = _filename(current, headers, ctype, body)
        result["filename"] = name
        actual_ext = _ext(name) or _infer_ext(ctype, body)
        if promised and actual_ext and actual_ext in RISKY_EXTS and actual_ext != promised:
            result["findings"].append(_finding(
                "high", "link_fake_file", "The link says %s but downloads %s" % (promised.lstrip(".").upper(), actual_ext.lstrip(".").upper()),
                "The link says %s but the download is %s." % (promised.lstrip(".").upper(), name),
                "Do not open the file. Keep the email as evidence and report it."))

        scan = scan_attachment(name, ctype, body, passwords=passwords)
        result["file_scan"] = scan
        if truncated and actual_ext in (".zip", ".rar", ".7z"):
            result["note"] = "File was too large to read fully."
            return result
        if scan.get("findings"):
            strongest = sorted(scan["findings"], key=lambda f: {"high": 0, "medium": 1, "low": 2}.get(f["severity"], 3))
            top = strongest[0]
            if top["severity"] == "high":
                result["findings"].append(_finding(
                    "high", "link_file_malware", "The file behind the link has malware signs",
                    "The link downloads %s. %s %s" % (name, top["title"] + ".", top["detail"]),
                    "Do not click or open it. Keep the email as evidence and report it."))
            elif top["severity"] == "medium":
                result["findings"].append(_finding(
                    "medium", "link_file_risk", "The file behind the link could not be fully checked",
                    "The link downloads %s. %s" % (name, top["title"] + "."),
                    "Do not open it unless you expected it and trust the sender."))
        return result
    except Exception as exc:
        result["note"] = "Link could not be read: %s" % type(exc).__name__
        return result

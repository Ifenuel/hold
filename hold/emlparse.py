"""Read a raw email into the fields Hold needs. Nothing here talks to the network."""
from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from typing import Optional

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+")


@dataclass
class Link:
    url: str
    text: str = ""
    domain: str = ""


@dataclass
class EmailDoc:
    raw: bytes
    sha256: str
    size: int
    from_name: str = ""
    from_addr: str = ""
    from_domain: str = ""
    reply_to_name: str = ""
    reply_to_addr: str = ""
    reply_to_domain: str = ""
    return_path: str = ""
    return_path_domain: str = ""
    to: str = ""
    subject: str = ""
    date: str = ""
    message_id: str = ""
    in_reply_to: str = ""
    references: str = ""
    sender_ip: str = ""
    auth_results: str = ""
    received: list[str] = field(default_factory=list)
    body_text: str = ""
    urls: list[Link] = field(default_factory=list)
    attachment_names: list[str] = field(default_factory=list)
    attachments: list[dict] = field(default_factory=list)
    list_unsubscribe: bool = False
    images: list[dict] = field(default_factory=list)
    remote_images: list[str] = field(default_factory=list)
    has_html: bool = False
    from_parse_failed: bool = False
    dkim_headers: list[str] = field(default_factory=list)
    forwarded: dict = field(default_factory=dict)


class _TextAndLinks(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.links: list[Link] = []
        self._skip = 0
        self._href: Optional[str] = None
        self._anchor: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "head"):
            self._skip += 1
        if tag == "a":
            href = dict(attrs).get("href")
            if href:
                self._href = href
                self._anchor = []
        if tag in ("br", "p", "div", "tr", "li", "h1", "h2", "h3", "table"):
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style", "head") and self._skip:
            self._skip -= 1
        if tag == "a" and self._href:
            self.links.append(Link(url=self._href.strip(), text=" ".join("".join(self._anchor).split())))
            self._href = None
            self._anchor = []
        if tag in ("p", "div", "tr", "li", "h1", "h2", "h3"):
            self.parts.append("\n")

    def handle_data(self, data):
        if self._skip:
            return
        self.parts.append(data)
        if self._href:
            self._anchor.append(data)

    def text(self) -> str:
        joined = "".join(self.parts)
        joined = re.sub(r"[ \t\r\f\v]+", " ", joined)
        joined = re.sub(r"\n\s*\n+", "\n", joined)
        return joined.strip()


def _domain_of(addr: str) -> str:
    addr = (addr or "").strip().lower()
    if "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[1].strip(" >,;\t")


def _clean_addr(addr: str) -> str:
    return (addr or "").strip().lower()


def parse_email(raw: bytes) -> EmailDoc:
    doc = EmailDoc(raw=raw, sha256=hashlib.sha256(raw).hexdigest(), size=len(raw))
    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw)
    except Exception:
        doc.from_parse_failed = True
        return doc

    name, addr = parseaddr(str(msg.get("From", "")))
    doc.from_name = str(name or "").strip()
    doc.from_addr = _clean_addr(str(addr or ""))
    doc.from_domain = _domain_of(doc.from_addr)

    rname, raddr = parseaddr(str(msg.get("Reply-To", "")))
    doc.reply_to_name = str(rname or "").strip()
    doc.reply_to_addr = _clean_addr(str(raddr or ""))
    doc.reply_to_domain = _domain_of(doc.reply_to_addr)

    rp_name, rp_addr = parseaddr(str(msg.get("Return-Path", "")))
    doc.return_path = _clean_addr(str(rp_addr or ""))
    doc.return_path_domain = _domain_of(doc.return_path)

    doc.to = str(msg.get("To", "") or "")
    doc.subject = str(msg.get("Subject", "") or "")
    doc.date = str(msg.get("Date", "") or "")
    doc.message_id = str(msg.get("Message-ID", "") or "")
    doc.in_reply_to = str(msg.get("In-Reply-To", "") or "")
    doc.references = str(msg.get("References", "") or "")
    doc.auth_results = " | ".join(str(h or "") for h in (msg.get_all("Authentication-Results") or []))
    doc.received = [str(h or "") for h in (msg.get_all("Received") or [])]
    doc.dkim_headers = [str(h or "") for h in (msg.get_all("DKIM-Signature") or [])]
    doc.list_unsubscribe = bool(msg.get("List-Unsubscribe") or str(msg.get("Precedence", "")).lower() in ("bulk", "list", "junk"))

    # Sender IP. Prefer the receiving server's own statement, else the first public IP in Received.
    ip = _ip_from_auth_results(doc.auth_results)
    if not ip:
        for line in doc.received:
            for cand in IPV4_RE.findall(line):
                if _is_public_ipv4(cand):
                    ip = cand
                    break
            if ip:
                break
    doc.sender_ip = ip or ""

    # Body parts and links.
    texts: list[str] = []
    html_parts: list[str] = []
    try:
        parts = list(msg.walk())
    except Exception:
        parts = []
    for part in parts:
        try:
            if part.is_multipart():
                continue
            ctype = part.get_content_type()
            disp = part.get_content_disposition()
            fname = part.get_filename()
            if ctype in {"image/png", "image/jpeg", "image/jpg", "image/webp", "image/gif", "image/bmp"}:
                payload = part.get_payload(decode=True) or b""
                if payload and len(payload) <= 1_500_000 and len(doc.images) < 10:
                    cid = str(part.get("Content-ID", "") or "").strip("<>")
                    doc.images.append({"name": fname or cid or "inline-image", "content_type": ctype, "data": payload})
            if fname:
                doc.attachment_names.append(fname)
                try:
                    payload = part.get_payload(decode=True) or b""
                    if payload and len(payload) <= 5_000_000 and len(doc.attachments) < 10:
                        doc.attachments.append({"name": fname, "content_type": ctype, "data": payload})
                except Exception:
                    pass
                continue
            if ctype == "text/plain" and disp != "attachment":
                payload = part.get_payload(decode=True) or b""
                texts.append(payload.decode(part.get_content_charset() or "utf-8", errors="replace"))
            elif ctype == "text/html" and disp != "attachment":
                payload = part.get_payload(decode=True) or b""
                html_parts.append(payload.decode(part.get_content_charset() or "utf-8", errors="replace"))
        except Exception:
            continue

    for h in html_parts:
        doc.has_html = True
        for m in re.finditer(r'<img\b[^>]{0,500}\bsrc\s*=\s*["\'](https?://[^"\']+)["\']', h, re.I):
            url = m.group(1).strip()
            if url and url not in doc.remote_images and len(doc.remote_images) < 10:
                doc.remote_images.append(url)
        for m in re.finditer(r"data:image/(png|jpeg|jpg|webp|gif);base64,([A-Za-z0-9+/=\s]+)", h, re.I):
            if len(doc.images) >= 10:
                break
            try:
                data = base64.b64decode(re.sub(r"\s+", "", m.group(2))[:2_000_000], validate=False)
            except Exception:
                continue
            if data and len(data) <= 1_500_000:
                doc.images.append({"name": "embedded-image", "content_type": "image/" + m.group(1).lower(), "data": data})
        parser = _TextAndLinks()
        try:
            parser.feed(h)
        except Exception:
            pass
        texts.append(parser.text())
        doc.urls.extend(parser.links)

    doc.body_text = "\n".join(t for t in texts if t).strip()
    doc.forwarded = _parse_forwarded(doc.body_text)

    for m in URL_RE.findall(doc.body_text):
        doc.urls.append(Link(url=m))

    seen: set[str] = set()
    clean_links: list[Link] = []
    for link in doc.urls:
        url = link.url.strip()
        if not url.lower().startswith(("http://", "https://")):
            continue
        if url in seen:
            continue
        seen.add(url)
        link.domain = _url_domain(url)
        clean_links.append(link)
    doc.urls = clean_links
    return doc


_FORWARD_SEP_RE = re.compile(
    r"(?im)^\s*(?:[-=_*]{2,}\s*(?:Forwarded message|Original message)\s*[-=_*]{2,}|Begin forwarded message:)\s*$"
)


def _parse_forwarded(text: str) -> dict:
    """Read the quoted headers of an inline forwarded message.

    A forwarded copy carries the forwarder in the real From header. The
    original sender only exists in the quoted text, so content and link checks
    need these fields to avoid blaming the forwarder for every external link.
    """
    if not text:
        return {}
    m = _FORWARD_SEP_RE.search(text)
    if not m:
        return {}
    lines = text[m.end(): m.end() + 2500].splitlines()
    fields: dict[str, str] = {}
    started = False
    last_key = ""
    for line in lines:
        s = line.strip()
        if not s:
            if started:
                break
            continue
        hm = re.match(r"^(From|Date|Subject|To|Cc|Reply-To|Sender):\s*(.*)$", s, re.I)
        if hm:
            started = True
            last_key = hm.group(1).lower()
            fields[last_key] = hm.group(2).strip()
            continue
        if started and line[:1] in (" ", "\t") and last_key:
            fields[last_key] = (fields[last_key] + " " + s).strip()
            continue
        if started:
            break
    if not fields.get("from"):
        return {}
    name, addr = parseaddr(fields["from"])
    addr = _clean_addr(str(addr or ""))
    dom = _domain_of(addr)
    if not addr and not dom:
        return {}
    return {
        "from_name": str(name or "").strip(),
        "from_addr": addr,
        "from_domain": dom,
        "subject": fields.get("subject", ""),
        "date": fields.get("date", ""),
        "to": fields.get("to", ""),
    }


def _ip_from_auth_results(ar: str) -> str:
    for pattern in (
        r"sender IP is\s+([0-9a-fA-F:.]+)",
        r"client-IP=([0-9a-fA-F:.]+)",
        r"\bip=([0-9a-fA-F:.]+)",
        r"smtp\.mailfrom=[^;]*?\[([0-9a-fA-F:.]+)\]",
    ):
        m = re.search(pattern, ar or "")
        if m:
            return m.group(1).strip("[]()")
    return ""


def _is_public_ipv4(ip: str) -> bool:
    try:
        parts = [int(x) for x in ip.split(".")]
        if len(parts) != 4 or any(p < 0 or p > 255 for p in parts):
            return False
        if parts[0] in (10, 127) or parts[0] == 0:
            return False
        if parts[0] == 192 and parts[1] == 168:
            return False
        if parts[0] == 172 and 16 <= parts[1] <= 31:
            return False
        if parts[0] == 169 and parts[1] == 254:
            return False
        return True
    except ValueError:
        return False


def _url_domain(url: str) -> str:
    m = re.match(r"https?://([^/:\?#]+)", url.strip(), re.I)
    if not m:
        return ""
    host = m.group(1).lower().strip(".")
    if host.startswith("www."):
        host = host[4:]
    return host


def domains_from_list(values: list[str]) -> list[str]:
    out = []
    for _, addr in getaddresses(values):
        d = _domain_of(addr)
        if d and d not in out:
            out.append(d)
    return out

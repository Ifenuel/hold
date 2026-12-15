"""Inspect attachments before an email is passed as safe.

No file is opened or run. Hold reads the bytes as data and looks for active
content, wrong file types, macro code and hidden executables.
"""
from __future__ import annotations

import io
import re
import zipfile

DANGEROUS_EXT = {
    ".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".js", ".jse", ".vbs", ".vbe",
    ".wsf", ".wsh", ".ps1", ".psm1", ".lnk", ".hta", ".iso", ".img", ".msi", ".msp",
    ".jar", ".reg", ".cpl", ".diagcab", ".application", ".gadget",
}
ARCHIVE_EXT = {".zip", ".rar", ".7z", ".tar", ".gz", ".cab", ".arj"}
MACRO_EXT = {".docm", ".xlsm", ".pptm", ".xlam", ".xla", ".dotm", ".potm", ".ppam"}
WEB_EXT = {".html", ".htm", ".xhtml", ".mht", ".mhtml", ".svg"}
OFFICE_OLD_EXT = {".doc", ".xls", ".ppt", ".dot", ".xlt", ".pot"}
OOXML_EXT = {".docx", ".xlsx", ".pptx", ".dotx", ".xltx", ".potx"}

PDF_STRONG = ("/JavaScript", "/JS", "/Launch", "/EmbeddedFile", "/EmbeddedFiles")
# Markers that appear in normal PDFs from Word, Google Docs and form tools.
# Hold does not flag these alone. Only active code, launch actions or embedded files do.
PDF_WEAK = ("/OpenAction", "/AA", "/GoToR", "/SubmitForm", "/RichMedia", "/XFA")


def _pdf_findings(data: bytes, passwords: list[str] | None = None) -> tuple[list[str], str, bool]:
    """Read the PDF object tree. Return (active markers, note, could_inspect).

    The old byte search matched /AA inside font names like /AAAAAA+Arial.
    pypdf reads the real object keys, so normal PDFs are not flagged.
    """
    try:
        from pypdf import PdfReader
        from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject
    except Exception:
        return _pdf_regex_fallback(data)
    try:
        reader = PdfReader(io.BytesIO(data), strict=False)
        opened_note = ""
        if reader.is_encrypted:
            opened = 0
            tries = [""] + [p for p in (passwords or []) if p]
            tried = set()
            for pw in tries:
                if pw in tried:
                    continue
                tried.add(pw)
                try:
                    if reader.decrypt(pw):
                        opened = 1
                        if pw:
                            opened_note = "PDF was locked. Hold opened it in memory with the password from the email and checked its content."
                        break
                except Exception:
                    continue
            if not opened:
                return [], "PDF is password-protected. Hold did not read its content.", False
        found: set[str] = set()
        seen: set[int] = set()
        steps = [0]

        def walk(obj, depth: int = 0) -> None:
            steps[0] += 1
            if steps[0] > 60000 or depth > 30 or obj is None:
                return
            if isinstance(obj, IndirectObject):
                key = obj.idnum
                if key in seen:
                    return
                seen.add(key)
                try:
                    walk(obj.get_object(), depth + 1)
                except Exception:
                    return
                return
            if isinstance(obj, (DictionaryObject,)) or hasattr(obj, "keys"):
                key = id(obj)
                if key in seen:
                    return
                seen.add(key)
                try:
                    keys = list(obj.keys())
                except Exception:
                    return
                for k in keys:
                    if k in PDF_STRONG:
                        found.add(str(k))
                for k in keys:
                    try:
                        walk(obj[k], depth + 1)
                    except Exception:
                        continue
            elif isinstance(obj, (list, tuple, ArrayObject)):
                key = id(obj)
                if key in seen:
                    return
                seen.add(key)
                for item in obj[:200]:
                    walk(item, depth + 1)

        walk(reader.trailer)
        return sorted(found), opened_note, True
    except Exception:
        return _pdf_regex_fallback(data)


def _pdf_regex_fallback(data: bytes) -> tuple[list[str], str, bool]:
    found = []
    for marker in PDF_STRONG:
        if re.search(re.escape(marker.encode()) + rb"(?![A-Za-z0-9])", data):
            found.append(marker)
    return sorted(found), "", True


def _ext(name: str) -> str:
    n = (name or "").lower().strip()
    return "." + n.rsplit(".", 1)[-1] if "." in n else ""


def _finding(severity: str, code: str, title: str, detail: str, advice: str) -> dict:
    return {"severity": severity, "code": code, "title": title, "detail": detail, "advice": advice}


def extract_passwords(text: str, limit: int = 3) -> list[str]:
    """Read a password that the sender wrote in the email. Never stored."""
    text = text or ""
    found = []
    stop = {"protected", "required", "needed", "is", "for", "to", "below", "above",
            "attached", "file", "pdf", "document", "the", "this", "and", "or", "your"}
    patterns = [
        r"(?i)\b(?:password|passcode|pass\s*word|pwd)\b\s*(?::|=|-|is)?\s*[\"'\u201c\u2018]?([A-Za-z0-9!@#$%^&*()_+={}\[\]:;,.?/\-]{3,40})[\"'\u201d\u2019]?",
        r"(?i)\b(?:use|enter)\s+(?:the\s+)?(?:password|passcode)\s+([A-Za-z0-9!@#$%^&*()_+={}\[\]:;,.?/\-]{3,40})",
    ]
    for pattern in patterns:
        for match in re.finditer(pattern, text):
            token = match.group(1).strip(".,;:)\]}")
            if not token or token.lower() in stop or token.lower() in [x.lower() for x in found]:
                continue
            found.append(token)
            if len(found) >= limit:
                return found
    return found


def scan_attachment(name: str, content_type: str, data: bytes, passwords: list[str] | None = None) -> dict:
    """Return a scan record with any findings for one attachment."""
    name = name or "attachment"
    ext = _ext(name)
    ctype = (content_type or "").lower()
    size = len(data or b"")
    findings: list[dict] = []
    kind = "file"
    detail_bits: list[str] = []

    if not data:
        findings.append(_finding("medium", "empty_attachment", "The attached file is empty",
                                 "%s has no content. It may not have downloaded fully." % name,
                                 "Do not open it. Ask the sender to send it again on a safe channel."))
        return {"name": name, "size": size, "kind": kind, "findings": findings, "safe": not findings}

    low = data.lower()
    head = low[:16]

    # A file name can lie about what the file is.
    if head.startswith(b"mz") and ext not in DANGEROUS_EXT:
        findings.append(_finding("high", "disguised_executable", "The file is a Windows program with a different name",
                                 "%s is named as %s but its bytes are a Windows executable." % (name, ext or "a file"),
                                 "Do not open it. Keep the email as evidence and report it."))
        kind = "executable"
    if head.startswith(b"\x7fELF") and ext not in DANGEROUS_EXT:
        findings.append(_finding("high", "disguised_executable", "The file is a Linux program with a different name",
                                 "%s carries a Linux executable." % name,
                                 "Do not open it. Keep the email as evidence and report it."))
        kind = "executable"

    if ext in DANGEROUS_EXT:
        findings.append(_finding("high", "dangerous_attachment", "The attached file can run code on your computer",
                                 "%s has the extension %s, which can run a program or script." % (name, ext),
                                 "Do not open it. Keep the email as evidence and report it."))
        kind = "executable"
    elif ext in WEB_EXT or ctype in ("text/html", "image/svg+xml"):
        findings.append(_finding("high", "web_attachment", "The attachment is a web page, not a document",
                                 "%s opens as a web page. Attackers use web pages to fake a login or download malware." % name,
                                 "Do not open it in a browser. Keep the email as evidence."))
        kind = "web"
    elif ext in ARCHIVE_EXT:
        kind = "archive"
        if head[:2] in (b"pk", b"mz"):
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as z:
                    names = z.namelist()[:300]
                    bad = [n for n in names if _ext(n) in DANGEROUS_EXT or _ext(n) in WEB_EXT or _ext(n) in MACRO_EXT]
                    if bad:
                        findings.append(_finding("high", "archive_payload", "The archive contains a file that can run code",
                                                 "%s holds: %s." % (name, ", ".join(bad[:5])),
                                                 "Do not extract or open it. Keep the email as evidence."))
                    elif not names:
                        findings.append(_finding("medium", "archive_unreadable", "The archive could not be read",
                                                 "%s is empty or its list is hidden." % name,
                                                 "Do not open it. Ask the sender to send the file another way."))
                    else:
                        detail_bits.append("%d files inside" % len(names))
            except Exception:
                findings.append(_finding("medium", "archive_locked", "The archive is locked or damaged",
                                         "%s could not be listed. A password can hide an executable from scanners." % name,
                                         "Do not open it. Ask the sender to send the real document on a safe channel."))
        elif ext == ".rar":
            findings.append(_finding("medium", "archive_unreadable", "The archive could not be checked",
                                     "%s is a RAR file. Hold cannot list it here." % name,
                                     "Do not open it unless you expected this file and you trust the sender."))
    elif ext in MACRO_EXT:
        findings.append(_finding("high", "macro_document", "The attachment is a macro-enabled Office file",
                                 "%s can run hidden code when it is opened." % name,
                                 "Do not enable macros or editing. Keep the email as evidence."))
        kind = "document"
    elif ext in OFFICE_OLD_EXT:
        kind = "document"
        if b"vbaproject" in low or b"macros" in low:
            findings.append(_finding("high", "macro_document", "The attachment contains Office macro code",
                                     "%s carries macro code that can run when opened." % name,
                                     "Do not enable macros. Keep the email as evidence."))
    elif ext in OOXML_EXT or "openxmlformats" in ctype:
        kind = "document"
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                names = z.namelist()
                lower_names = [n.lower() for n in names]
                if any("vbaproject.bin" in n for n in lower_names):
                    findings.append(_finding("high", "macro_document", "The Office file carries hidden macro code",
                                             "%s is named as a normal document, but it holds a VBA macro project." % name,
                                             "Do not open it or enable editing. Keep the email as evidence and report it."))
                else:
                    bad_parts = [n for n in names if _ext(n) in DANGEROUS_EXT or _ext(n) in WEB_EXT]
                    if bad_parts:
                        findings.append(_finding("high", "archive_payload", "The Office file carries a hidden program or web page",
                                                 "%s holds: %s." % (name, ", ".join(bad_parts[:5])),
                                                 "Do not open it. Keep the email as evidence and report it."))
                for n in names:
                    if not n.lower().endswith(".rels"):
                        continue
                    try:
                        rel = z.read(n)[:300000].decode("utf-8", errors="ignore")
                    except Exception:
                        continue
                    if re.search(r"attachedTemplate", rel, re.I) or re.search(r'Target\s*=\s*"[^"]+\.(dotm|docm|xlsm|pptm|exe|js|vbs|bat|cmd|ps1)"', rel, re.I):
                        findings.append(_finding("high", "external_template", "The Office file loads a template or program from outside",
                                                 "%s has an external relationship in %s that can load active content." % (name, n),
                                                 "Do not open it. Keep the email as evidence and report it."))
                        break
                if not findings:
                    detail_bits.append("Office file checked: no macros, embedded programs or external templates found")
        except Exception:
            detail_bits.append("Office file could not be opened as a zip; content was not fully checked")
    elif ext == ".pdf" or ctype == "application/pdf":
        kind = "pdf"
        if not head.startswith(b"%pdf"):
            findings.append(_finding("high", "fake_pdf", "The file is not a real PDF",
                                     "%s is named as a PDF but its bytes are not a PDF. It may be a web page or a program." % name,
                                     "Do not open it. Keep the email as evidence and report it."))
            kind = "unknown"
        else:
            strong, note, inspected = _pdf_findings(data, passwords=passwords)
            if strong:
                findings.append(_finding("high", "pdf_active_content", "The PDF contains active code",
                                         "%s has %s. A normal offer letter or invoice does not need JavaScript, launch actions or embedded files." % (name, ", ".join(strong)),
                                         "Do not open it. Keep the email as evidence."))
            elif note:
                detail_bits.append(note)
            if not findings and inspected:
                detail_bits.append("PDF checked: no scripts, launch actions or embedded files found")
    else:
        kind = "document_or_other"

    if ext == ".pdf" and b"<script" in low:
        findings.append(_finding("high", "fake_pdf", "The file is a web page that is named as a PDF",
                                 "%s contains HTML script code." % name,
                                 "Do not open it. Keep the email as evidence."))

    return {"name": name, "size": size, "kind": kind, "findings": findings, "safe": not findings, "notes": detail_bits}


def summarize_scans(scans: list[dict]) -> str:
    """One short line for the findings list and PDF evidence."""
    if not scans:
        return ""
    bits = []
    for s in scans:
        if s["safe"]:
            bits.append("%s: clear" % s["name"])
        else:
            bits.append("%s: %s" % (s["name"], ", ".join(f["title"] for f in s["findings"][:2])))
    return "; ".join(bits)

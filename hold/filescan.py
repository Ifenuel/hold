"""Inspect attachments before an email is passed as safe.

No file is opened or run. Hold reads the bytes as data and looks for active
content, wrong file types, macro code and hidden executables.
"""
from __future__ import annotations

import io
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

PDF_STRONG = (b"/JavaScript", b"/JS", b"/Launch", b"/EmbeddedFile", b"/EmbeddedFiles")
PDF_MEDIUM = (b"/OpenAction", b"/AA", b"/GoToR", b"/SubmitForm", b"/RichMedia", b"/XFA")


def _ext(name: str) -> str:
    n = (name or "").lower().strip()
    return "." + n.rsplit(".", 1)[-1] if "." in n else ""


def _finding(severity: str, code: str, title: str, detail: str, advice: str) -> dict:
    return {"severity": severity, "code": code, "title": title, "detail": detail, "advice": advice}


def scan_attachment(name: str, content_type: str, data: bytes) -> dict:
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
    elif ext == ".pdf" or ctype == "application/pdf":
        kind = "pdf"
        if not head.startswith(b"%pdf"):
            findings.append(_finding("high", "fake_pdf", "The file is not a real PDF",
                                     "%s is named as a PDF but its bytes are not a PDF. It may be a web page or a program." % name,
                                     "Do not open it. Keep the email as evidence and report it."))
            kind = "unknown"
        else:
            strong = [t.decode() for t in PDF_STRONG if t in data]
            medium = [t.decode() for t in PDF_MEDIUM if t in data]
            if strong:
                findings.append(_finding("high", "pdf_active_content", "The PDF contains active code",
                                         "%s has %s. A normal offer letter or invoice does not need JavaScript or embedded files." % (name, ", ".join(strong)),
                                         "Do not open it. Keep the email as evidence."))
            elif medium:
                findings.append(_finding("medium", "pdf_active_action", "The PDF has an automatic action",
                                         "%s has %s. It can open a link or send data when the file is opened." % (name, ", ".join(medium)),
                                         "Do not open it unless you trust the sender. Use a PDF viewer that asks before actions."))
            if b"/Encrypt" in data:
                findings.append(_finding("medium", "pdf_encrypted", "The PDF is password-protected or locked",
                                         "%s is encrypted, so Hold cannot read its content." % name,
                                         "Do not enter a password from the email. Ask the sender to send it another way."))
            if not findings:
                detail_bits.append("PDF checked: no scripts, embedded files or automatic actions found")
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

"""Inspect attachments before an email is passed as safe.

No file is opened or run. Hold reads the bytes as data and looks for active
content, wrong file types, macro code and hidden executables.
"""
from __future__ import annotations

import hashlib
import io
import math
import re
import struct
import zipfile
from pathlib import Path

DANGEROUS_EXT = {
    ".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".js", ".jse", ".vbs", ".vbe",
    ".wsf", ".wsh", ".ps1", ".psm1", ".lnk", ".hta", ".msi", ".msp",
    ".jar", ".reg", ".cpl", ".diagcab", ".application", ".gadget", ".efi",
}
DISK_IMAGE_EXT = {".img", ".iso", ".dd", ".raw", ".vhd", ".vhdx", ".vmdk"}
IMAGE_EXT = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".tif", ".tiff", ".ico", ".heic", ".avif"}
DANGEROUS_SCRIPT_MARKERS = (
    b"<script", b"javascript:", b"powershell -enc", b"powershell.exe", b"wscript.shell",
    b"createobject(\"wscript.shell\")", b"cmd.exe /c", b"mshta", b"bitcoin", b"ransom",
    b"decrypt your files", b"your files have been encrypted", b"eicar-standard-antivirus-test-file",
)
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
                            opened_note = "PDF was locked. Hold opened it in memory with the password you gave and checked its content."
                        break
                except Exception:
                    continue
            if not opened:
                return [], "PDF is password-protected. Hold did not read its content. Enter the password in the password box if you know it.", False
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



def _unlock_office(data: bytes, passwords: list[str] | None = None) -> tuple[bytes | None, str]:
    """Try supplied passwords on a locked Office file in memory. Never save them."""
    try:
        import msoffcrypto
    except Exception:
        return None, ""
    tries = [p for p in (passwords or []) if p]
    try:
        probe = msoffcrypto.OfficeFile(io.BytesIO(data))
        encrypted = bool(probe.is_encrypted())
    except Exception:
        return None, ""
    if not encrypted:
        return None, ""
    for pw in tries:
        try:
            f = msoffcrypto.OfficeFile(io.BytesIO(data))
            f.load_key(password=pw)
            out = io.BytesIO()
            f.decrypt(out)
            raw = out.getvalue()
            if raw:
                return raw, "Office file was locked. Hold opened it in memory with the password you gave and checked its content."
        except Exception:
            continue
    return None, "Office file is password-protected. Hold did not read its content. Enter the password in the password box if you know it."


def _entropy(raw: bytes) -> float:
    if not raw:
        return 0.0
    counts = [0] * 256
    for b in raw:
        counts[b] += 1
    n = len(raw)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def _image_kind(data: bytes) -> str:
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG"
    if data.startswith(b"GIF87a") or data.startswith(b"GIF89a"):
        return "GIF"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "WebP"
    if data.startswith(b"BM"):
        return "BMP"
    if data.startswith(b"II*\x00") or data.startswith(b"MM\x00*"):
        return "TIFF"
    if data.startswith(b"\x00\x00\x01\x00"):
        return "ICO"
    return ""


def _image_tail_offset(data: bytes, kind: str) -> int:
    if kind == "JPEG":
        i = data.rfind(b"\xff\xd9")
        return i + 2 if i >= 0 else 0
    if kind == "PNG":
        i = data.rfind(b"IEND")
        return i + 8 if i >= 0 and i + 8 <= len(data) else 0
    if kind == "GIF":
        i = data.rfind(b"\x3b")
        return i + 1 if i >= 0 else 0
    if kind == "WebP" and len(data) >= 8:
        size = struct.unpack("<I", data[4:8])[0] + 8
        return size if size <= len(data) else 0
    if kind == "BMP" and len(data) >= 6:
        size = struct.unpack("<I", data[2:6])[0]
        return size if 0 < size <= len(data) else 0
    return 0



def _scan_image_bytes(data: bytes, name: str) -> tuple[list[dict], list[str], bool]:
    """Read an image header, metadata and trailer without running it."""
    findings: list[dict] = []
    notes: list[str] = []
    kind = _image_kind(data)
    if not kind:
        return findings, notes, False
    notes.append("Real %s image" % kind)
    try:
        from PIL import Image
        old_limit = Image.MAX_IMAGE_PIXELS
        Image.MAX_IMAGE_PIXELS = 80_000_000
        try:
            with Image.open(io.BytesIO(data)) as im:
                w, h = im.size
                if w * h > 80_000_000:
                    findings.append(_finding("medium", "image_bomb", "The image is too large to open safely",
                                             "%s is %s x %s pixels. Very large images can crash a viewer or scanner." % (name, w, h),
                                             "Do not open it on a phone or office computer. Ask for a smaller image."))
                meta_bits = []
                info = dict(im.info or {})
                try:
                    info.update(getattr(im, "text", {}) or {})
                except Exception:
                    pass
                for k in ("comment", "Comment", "Description", "Software", "Artist", "Title", "XML:com.adobe.xmp"):
                    if k in info and info[k]:
                        meta_bits.append(str(info[k])[:5000])
                try:
                    for k, v in im.getexif().items():
                        meta_bits.append(str(v)[:2000])
                except Exception:
                    pass
                meta = " ".join(meta_bits).lower()
                for marker in DANGEROUS_SCRIPT_MARKERS:
                    if marker.decode("latin1", errors="ignore") in meta:
                        findings.append(_finding("high", "image_hidden_script", "The image metadata carries a hidden script or program",
                                                 "%s has active code words inside its metadata." % name,
                                                 "Do not open or share it. Keep the email as evidence and report it."))
                        break
        finally:
            Image.MAX_IMAGE_PIXELS = old_limit
    except Exception:
        notes.append("Image metadata could not be read; header check still ran")
    end = _image_tail_offset(data, kind)
    if end and end < len(data):
        nonpad = data[end:].strip(b"\x00 \t\r\n")
        if nonpad:
            low = nonpad.lower()
            hit = ""
            for marker in (b"mz", b"\x7felf", b"pk\x03\x04", b"%pdf", b"<script", b"javascript:",
                           b"powershell", b"cmd.exe", b"wscript", b"mshta"):
                if marker in low[:4096] or (marker == b"mz" and low.startswith(b"mz")):
                    hit = marker.decode("latin1", errors="ignore")
                    break
            if hit:
                findings.append(_finding("high", "image_embedded_payload", "The image has a program or script hidden after its end",
                                         "%s is a real %s image, but extra bytes after the image end look like %s." % (name, kind, hit),
                                         "Do not open it. Keep the email as evidence and report it."))
            elif len(nonpad) >= 1024 and _entropy(nonpad[:262144]) > 6.8:
                findings.append(_finding("medium", "image_hidden_data", "The image carries hidden data after its end",
                                         "%s has %d unexplained bytes after the image end. Hidden data can carry steganography or a hidden file." % (name, len(nonpad)),
                                         "Do not trust this image. Ask the sender to send it again on a safe channel."))
            elif len(nonpad) >= 4096:
                findings.append(_finding("medium", "image_hidden_data", "The image has extra hidden data after its end",
                                         "%s has %d bytes after the image end." % (name, len(nonpad)),
                                         "Check the sender on a safe channel before you open it."))
    if not findings:
        notes.append("Image checked: no hidden program, script or appended payload found")
    return findings, notes, True



def _iso_entries(data, max_entries: int = 500) -> list[str]:
    """List file names in an ISO 9660 image without mounting it."""
    names: list[str] = []
    try:
        if len(data) < 32768 + 2048 or data[32769:32774] != b"CD001":
            return names
        pvd = data[32768:32768 + 2048]
        root = pvd[156:156 + 34]
        extent = struct.unpack("<I", root[2:6])[0]
        length = struct.unpack("<I", root[10:14])[0]
        queue = [(extent, length)]
        seen = set()
        while queue and len(names) < max_entries:
            ext, ln = queue.pop(0)
            if (ext, ln) in seen or ln <= 0 or ln > 10_000_000:
                continue
            seen.add((ext, ln))
            start = ext * 2048
            if start + ln > len(data):
                continue
            block = data[start:start + min(ln, 512 * 1024)]
            pos = 0
            while pos < len(block) and len(names) < max_entries:
                reclen = block[pos]
                if reclen == 0:
                    pos = ((pos // 2048) + 1) * 2048
                    continue
                if pos + reclen > len(block) or reclen < 33:
                    break
                rec = block[pos:pos + reclen]
                ext2 = struct.unpack("<I", rec[2:6])[0]
                ln2 = struct.unpack("<I", rec[10:14])[0]
                flags = rec[25]
                nlen = rec[32]
                raw_name = rec[33:33 + nlen]
                pos += reclen
                if raw_name in (b"\x00", b"\x01"):
                    continue
                nm = raw_name.decode("utf-8", errors="ignore").split(";")[0]
                if flags & 2:
                    queue.append((ext2, ln2))
                else:
                    names.append(nm)
    except Exception:
        return names
    return names


def _scan_disk_image_bytes(data: bytes, name: str) -> tuple[list[dict], list[str], str]:
    findings: list[dict] = []
    notes: list[str] = []
    kind = "disk_image"
    size = len(data)
    if size < 512:
        notes.append("Disk image is too small to contain a partition table")
        return findings, notes, kind
    parts = []
    if data[510:512] == b"\x55\xaa":
        for i in range(4):
            ent = data[446 + i * 16:462 + i * 16]
            if len(ent) == 16 and any(ent):
                ptype = ent[4]
                lba = struct.unpack("<I", ent[8:12])[0]
                sectors = struct.unpack("<I", ent[12:16])[0]
                parts.append("partition %d: type 0x%02x, start %d, sectors %d" % (i + 1, ptype, lba, sectors))
        if parts:
            notes.append("MBR partition table read: " + "; ".join(parts[:4]))
        else:
            notes.append("Boot signature found but the partition table is empty")
    if data[512:520] == b"EFI PART":
        notes.append("GPT partition table signature found")
    if b"_FVH" in data[:4096]:
        findings.append(_finding("medium", "firmware_volume_unverified", "The disk image contains a UEFI firmware volume",
                                 "%s has a UEFI firmware volume signature. Hold cannot verify its signature or Secure Boot chain." % name,
                                 "Do not flash or boot this image. Ask the sender for a signed copy from the vendor."))
        notes.append("UEFI firmware volume signature found; signatures were not verified")
    iso_names = _iso_entries(data)
    if iso_names:
        notes.append("ISO 9660 file list read: %d files" % len(iso_names))
        bad = [n for n in iso_names if _ext(n) in DANGEROUS_EXT or _ext(n) in WEB_EXT or _ext(n) in MACRO_EXT]
        if bad:
            findings.append(_finding("high", "disk_image_payload", "The disk image carries files that can run code",
                                     "%s holds: %s." % (name, ", ".join(bad[:8])),
                                     "Do not open or mount the image. Keep the email as evidence and report it."))
    low_head = data[:4096].lower()
    for marker in DANGEROUS_SCRIPT_MARKERS:
        if marker in low_head:
            findings.append(_finding("high", "disk_image_boot_threat", "The disk image boot area carries a malicious script marker",
                                     "%s has %r in its first 4 KB." % (name, marker.decode("latin1", errors="ignore")),
                                     "Do not boot or mount it. Keep the email as evidence and report it."))
            break
    low_all = data.lower()
    if b"eicar-standard-antivirus-test-file" in low_all:
        findings.append(_finding("high", "disk_image_malware_marker", "The disk image contains an antivirus test malware marker",
                                 "%s contains the EICAR test string used to check malware detection." % name,
                                 "Do not mount or open it on a work computer. Check it in an isolated machine."))
    elif any(m in low_all for m in (b"powershell -enc", b"wscript.shell", b"createobject(\"wscript.shell\")")):
        findings.append(_finding("high", "disk_image_script_payload", "The disk image contains a hidden script payload",
                                 "%s contains PowerShell or Windows Script Host code." % name,
                                 "Do not mount or open it on a work computer. Check it in an isolated machine."))
    if not any(f["severity"] == "high" for f in findings):
        if parts or data[512:520] == b"EFI PART" or iso_names:
            findings.append(_finding("medium", "disk_image_attachment", "The file is a disk image and can carry hidden programs",
                                     "%s is a disk image. Hold read its structure and found no known threat marker. Only open it in an isolated machine." % name,
                                     "Do not mount it on a work computer. Ask the sender why they sent a disk image."))
        else:
            findings.append(_finding("medium", "disk_image_unreadable", "The disk image structure was not recognised",
                                     "%s is named as a disk image but Hold did not find a known partition table, ISO or boot signature." % name,
                                     "Do not open it. Ask the sender for the original file on a safe channel."))
    if not notes:
        notes.append("Disk image read-only scan ran; it was not mounted and no file was run")
    return findings, notes, kind



_RANSOM_PE_MARKERS = (
    b"vssadmin delete shadows", b"vssadmin.exe delete shadows", b"delete shadows /all",
    b"wmic shadowcopy delete", b"wbadmin delete catalog", b"bcdedit /set",
    b"recoveryenabled no", b"wevtutil cl", b"cipher /w", b"powershell -enc",
    b"powershell.exe -nop", b"certutil -urlcache", b"bitsadmin /transfer",
    b"schtasks /create", b"currentversion\\run", b"your files have been encrypted",
    b"decrypt your files", b".onion", b"torproject", b"bitcoin", b"monero",
)


def _pe_findings(data: bytes, name: str) -> tuple[list[dict], list[str]]:
    """Parse a Windows PE file as data and look for ransomware and loader behaviour."""
    findings: list[dict] = []
    notes: list[str] = []
    if len(data) < 64 or data[:2] != b"MZ":
        return findings, notes
    try:
        pe_off = struct.unpack("<I", data[0x3C:0x40])[0]
    except Exception:
        return findings, notes
    if pe_off <= 0 or pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
        notes.append("MZ header found but there is no valid PE header")
        return findings, notes
    try:
        sections = struct.unpack("<H", data[pe_off + 6:pe_off + 8])[0]
        opt_size = struct.unpack("<H", data[pe_off + 20:pe_off + 22])[0]
        sec_off = pe_off + 24 + opt_size
        high_entropy = []
        last_end = 0
        for i in range(min(sections, 64)):
            p = sec_off + i * 40
            if p + 40 > len(data):
                break
            raw_size = struct.unpack("<I", data[p + 16:p + 20])[0]
            raw_ptr = struct.unpack("<I", data[p + 20:p + 24])[0]
            sec_name = data[p:p + 8].rstrip(b"\x00").decode("latin1", errors="ignore")
            if raw_size and raw_ptr and raw_ptr + raw_size <= len(data):
                last_end = max(last_end, raw_ptr + raw_size)
                chunk = data[raw_ptr:raw_ptr + min(raw_size, 512 * 1024)]
                if len(chunk) >= 4096 and _entropy(chunk) > 7.25:
                    high_entropy.append(sec_name or "?")
        notes.append("PE file parsed: %d section(s)" % sections)
        low = data.lower()
        hits = sorted({m.decode("latin1", errors="ignore") for m in _RANSOM_PE_MARKERS if m in low})
        if hits:
            strong_ransom = any(x in hits for x in ("vssadmin delete shadows", "vssadmin.exe delete shadows", "delete shadows /all", "wmic shadowcopy delete", "wbadmin delete catalog", "bcdedit /set", "recoveryenabled no", "your files have been encrypted", "decrypt your files"))
            sev = "high" if strong_ransom or len(hits) >= 3 else "medium"
            findings.append(_finding(sev, "pe_suspicious_commands", "The program contains ransomware or loader commands",
                                     "%s has %s inside its code or data." % (name, ", ".join(hits[:6])),
                                     "Do not run it. Keep the email as evidence and report it."))
        if high_entropy:
            findings.append(_finding("medium", "pe_packed", "The program is packed or encrypted",
                                     "%s has high-entropy sections (%s). Packed programs hide their code from scanners." % (name, ", ".join(high_entropy[:4])),
                                     "Do not run it unless you trust the sender and expected this file."))
        if last_end and len(data) > last_end + 4096:
            overlay = data[last_end:]
            if any(m in overlay.lower()[:65536] for m in (b"mz", b"pk\x03\x04", b"<script", b"powershell")):
                findings.append(_finding("high", "pe_overlay_payload", "The program hides another program or script after its code",
                                         "%s has %d extra bytes after its last section with an embedded program or script." % (name, len(overlay)),
                                         "Do not run it. Keep the email as evidence and report it."))
            else:
                notes.append("PE file has %d extra bytes after its last section" % len(overlay))
    except Exception:
        notes.append("PE header could not be parsed")
    return findings, notes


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

    if head.startswith(b"mz"):
        pe_findings, pe_notes = _pe_findings(data, name)
        findings.extend(pe_findings)
        detail_bits.extend(pe_notes)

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
    elif ext in DISK_IMAGE_EXT:
        dfind, dnotes, kind = _scan_disk_image_bytes(data, name)
        findings.extend(dfind)
        detail_bits.extend(dnotes)
    elif (ext in IMAGE_EXT or ctype.startswith("image/")) and "svg" not in ctype:
        kind = "image"
        ifind, inotes, real_img = _scan_image_bytes(data, name)
        findings.extend(ifind)
        detail_bits.extend(inotes)
        if not real_img and not any(f["code"] == "disguised_executable" for f in findings):
            findings.append(_finding("high", "fake_image", "The file is not a real image",
                                     "%s is named as an image but its bytes are not a valid image." % name,
                                     "Do not open it. Keep the email as evidence and report it."))
    elif ext in ARCHIVE_EXT:
        kind = "archive"
        if head[:2] in (b"pk", b"mz"):
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as z:
                    names = z.namelist()[:300]
                    infos = z.infolist()[:300]
                    total_unpacked = sum(max(0, i.file_size) for i in infos)
                    largest = max((i.file_size for i in infos), default=0)
                    ratio = (total_unpacked / max(1, sum(max(1, i.compress_size) for i in infos)))
                    if total_unpacked > 200_000_000 or (largest > 10_000_000 and ratio > 200):
                        findings.append(_finding("high", "archive_bomb", "The archive can expand into a huge file",
                                                 "%s lists %d bytes when unpacked (ratio %.0f). This is a zip bomb or a very large file bomb." % (name, total_unpacked, ratio),
                                                 "Do not extract it. Keep the email as evidence and report it."))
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
        if head.startswith(b"\xd0\xcf\x11\xe0") and passwords:
            unlocked, unlock_note = _unlock_office(data, passwords)
            if unlocked:
                data = unlocked
                low = data.lower()
                detail_bits.append(unlock_note)
            elif unlock_note:
                detail_bits.append(unlock_note)
        if b"vbaproject" in low or b"macros" in low:
            findings.append(_finding("high", "macro_document", "The attachment contains Office macro code",
                                     "%s carries macro code that can run when opened." % name,
                                     "Do not enable macros. Keep the email as evidence."))
    elif ext in OOXML_EXT or "openxmlformats" in ctype:
        kind = "document"
        zip_data = data
        if not zipfile.is_zipfile(io.BytesIO(data)) and head.startswith(b"\xd0\xcf\x11\xe0"):
            unlocked, unlock_note = _unlock_office(data, passwords)
            if unlocked:
                zip_data = unlocked
                detail_bits.append(unlock_note)
            elif unlock_note:
                detail_bits.append(unlock_note)
        try:
            with zipfile.ZipFile(io.BytesIO(zip_data)) as z:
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
                        with z.open(n) as fh:
                            rel = fh.read(300000).decode("utf-8", errors="ignore")
                    except Exception:
                        continue
                    if re.search(r"attachedTemplate", rel, re.I) or re.search(r'Target\s*=\s*"[^"]+\.(dotm|docm|xlsm|pptm|exe|js|vbs|bat|cmd|ps1)"', rel, re.I):
                        findings.append(_finding("high", "external_template", "The Office file loads a template or program from outside",
                                                 "%s has an external relationship in %s that can load active content." % (name, n),
                                                 "Do not open it. Keep the email as evidence and report it."))
                        break
                for n in names:
                    if _ext(n) not in IMAGE_EXT:
                        continue
                    try:
                        with z.open(n) as fh:
                            img_raw = fh.read(10_000_001)
                    except Exception:
                        continue
                    if len(img_raw) > 10_000_000:
                        continue
                    ifind, inotes, real_img = _scan_image_bytes(img_raw, n)
                    for f in ifind:
                        f = dict(f)
                        f["detail"] = f["detail"].replace(n, "%s: %s" % (name, n))
                        findings.append(f)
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

    if not findings:
        for marker in (b"eicar-standard-antivirus-test-file", b"powershell -enc", b"wscript.shell",
                       b"createobject(\"wscript.shell\")", b"your files have been encrypted",
                       b"decrypt your files"):
            if marker in low:
                findings.append(_finding("high", "malware_marker", "The file contains a malware or script marker",
                                         "%s contains %r." % (name, marker.decode("latin1", errors="ignore")),
                                         "Do not open it. Keep the email as evidence and report it."))
                break

    # YARA-X reads the bytes as data. It scans the file and files inside zip or Office packages.
    try:
        from . import yara_scan
        yeng = yara_scan.engine_info()
        if yeng.get("available"):
            ymatches = yara_scan.scan_bytes(data, name)
            if ext in ARCHIVE_EXT or ext in OOXML_EXT or zipfile.is_zipfile(io.BytesIO(data)):
                ymatches += yara_scan.scan_zip_members(data, name)
            known = {(f["code"], f["detail"]) for f in findings}
            for yf in ymatches:
                key = (yf["code"], yf["detail"])
                if key in known:
                    continue
                known.add(key)
                findings.append(_finding(yf["severity"], yf["code"], yf["title"], yf["detail"], yf["advice"]))
            if not any("YARA-X scan ran" in n for n in detail_bits):
                detail_bits.append("YARA-X scan ran (%d rule(s))" % len(yeng.get("rules", [])))
    except Exception:
        pass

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

def scan_file_path(path: str | Path, password: str = "") -> dict:
    """Scan one file from disk without running or mounting it.

    Small files use the full attachment scanner. Large files are streamed in
    chunks for a full SHA-256 and a complete high-signal marker scan.
    """
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError("File not found: %s" % path)
    name = path.name
    ext = _ext(name)
    size = path.stat().st_size
    notes: list[str] = []
    findings: list[dict] = []
    passwords = [password] if password else []
    digest = hashlib.sha256()
    if size <= 32 * 1024 * 1024:
        data = path.read_bytes()
        digest.update(data)
        rec = scan_attachment(name, "", data, passwords=passwords)
        rec["sha256"] = digest.hexdigest()
        rec["size"] = size
        rec["path"] = str(path)
        rec["notes"] = rec.get("notes", [])
        rec["verdict"] = "HOLD" if any(f["severity"] == "high" for f in rec["findings"]) else (
            "CHECK" if rec["findings"] else "OK")
        if rec["kind"] in ("document_or_other", "file"):
            head = data[:4096].lower()
            if b"<?php" in head or b"#!" in head[:4]:
                findings = rec["findings"]
                findings.append(_finding("medium", "script_file", "The file contains script code",
                                         "%s starts like a script or web program." % name,
                                         "Do not open or run it unless you expected this file from a trusted source."))
            elif any(m in head for m in DANGEROUS_SCRIPT_MARKERS):
                findings = rec["findings"]
                findings.append(_finding("high", "script_file", "The file contains a hidden script marker",
                                         "%s starts with a script or malware keyword." % name,
                                         "Do not open it. Keep it as evidence and report it."))
            rec["safe"] = not rec["findings"]
            rec["verdict"] = "HOLD" if any(f["severity"] == "high" for f in rec["findings"]) else (
                "CHECK" if rec["findings"] else "OK")
        return rec
    kind = "disk_image" if ext in DISK_IMAGE_EXT else ("image" if ext in IMAGE_EXT else "file")
    markers = DANGEROUS_SCRIPT_MARKERS + (b"\x7felf", b"mz")
    overlap = max(len(m) for m in markers)
    found_markers = set()
    first = b""
    last = b""
    with open(path, "rb") as f:
        prev = b""
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            if not first:
                first = chunk[:1024 * 1024]
            digest.update(chunk)
            window = (prev + chunk).lower()
            for m in (b"eicar-standard-antivirus-test-file", b"powershell -enc", b"wscript.shell",
                      b"createobject(\"wscript.shell\")", b"your files have been encrypted",
                      b"decrypt your files"):
                if m in window:
                    found_markers.add(m.decode("latin1", errors="ignore"))
            prev = window[-overlap:]
            last = chunk[-65536:]
    if found_markers:
        findings.append(_finding("high", "file_malware_marker", "The file contains a script or malware keyword",
                                 "%s contains: %s." % (name, ", ".join(sorted(found_markers)[:4])),
                                 "Do not open it. Keep it as evidence and report it."))
    if kind == "disk_image":
        parts = []
        structural = False
        if len(first) >= 512 and first[510:512] == b"\x55\xaa":
            for i in range(4):
                ent = first[446 + i * 16:462 + i * 16]
                if any(ent):
                    parts.append("partition %d: type 0x%02x, start %d" % (i + 1, ent[4], struct.unpack("<I", ent[8:12])[0]))
            structural = bool(parts)
        if first[512:520] == b"EFI PART":
            notes.append("GPT partition table signature found")
            structural = True
        if parts:
            notes.append("MBR partition table read: " + "; ".join(parts[:4]))
        iso_names = []
        try:
            if len(first) >= 32768 + 2048 and first[32769:32774] == b"CD001":
                # For a large ISO, read only the volume descriptor and directory extents via file seeks.
                import mmap
                with open(path, "rb") as f2:
                    with mmap.mmap(f2.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                        iso_names = _iso_entries(mm, 1000)
                structural = True
        except Exception:
            pass
        if iso_names:
            notes.append("ISO 9660 file list read: %d files" % len(iso_names))
            bad = [n for n in iso_names if _ext(n) in DANGEROUS_EXT or _ext(n) in WEB_EXT or _ext(n) in MACRO_EXT]
            if bad:
                findings.append(_finding("high", "disk_image_payload", "The disk image carries files that can run code",
                                         "%s holds: %s." % (name, ", ".join(bad[:8])),
                                         "Do not open or mount the image. Keep the email as evidence and report it."))
        if not any(f["severity"] == "high" for f in findings):
            if structural:
                findings.append(_finding("medium", "disk_image_attachment", "The file is a disk image and can carry hidden programs",
                                         "%s is a disk image. Hold read its structure and scanned every byte for known markers. It did not parse every file system inside the image." % name,
                                         "Do not mount it on a work computer. Check it in an isolated machine."))
            else:
                findings.append(_finding("medium", "disk_image_unreadable", "The disk image structure was not recognised",
                                         "%s is named as a disk image but Hold did not find a known partition table, ISO or boot signature." % name,
                                         "Do not open it. Ask the sender for the original file on a safe channel."))
        notes.append("Every byte was hashed and scanned in a stream; the image was not mounted and no file was run")
    elif kind == "image":
        try:
            from PIL import Image
            with Image.open(path) as im:
                w, h = im.size
                if w * h > 80_000_000:
                    findings.append(_finding("medium", "image_bomb", "The image is very large and can crash a viewer",
                                             "%s is %s x %s pixels." % (name, w, h),
                                             "Do not open it on a normal work computer."))
        except Exception:
            notes.append("Large image metadata could not be read; every byte was still scanned")
        if any(m in (first + last).lower() for m in (b"<script", b"powershell", b"wscript.shell")):
            findings.append(_finding("high", "image_hidden_script", "The image carries script or program words near its content",
                                     "%s contains script words at its start or end." % name,
                                     "Do not open it. Keep it as evidence."))
        notes.append("Every byte was hashed and scanned in a stream; no file was opened or run")
    else:
        if first.startswith(b"MZ") or first.startswith(b"\x7fELF"):
            findings.append(_finding("high", "executable_file", "The file is a program",
                                     "%s starts as a Windows or Linux executable." % name,
                                     "Do not run it unless you expected this program from a trusted source."))
        elif first[:4] == b"#!" or b"<?php" in first[:4096].lower():
            findings.append(_finding("medium", "script_file", "The file contains script code",
                                     "%s starts as a script or web program." % name,
                                     "Do not open or run it unless you expected this file."))
        notes.append("Every byte was hashed and scanned in a stream; the file was not opened or run")
    verdict = "HOLD" if any(f["severity"] == "high" for f in findings) else ("CHECK" if findings else "OK")
    return {"name": name, "path": str(path), "size": size, "sha256": digest.hexdigest(), "kind": kind,
            "findings": findings, "notes": notes, "safe": not findings, "verdict": verdict}

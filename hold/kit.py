"""Offline first-response kit: scan one folder or mounted drive and write an evidence report."""
from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

from .evidence import CustodyLog

RANSOM_EXT = (".locked", ".enc", ".encrypted", ".crypt", ".cry", ".ryk", ".conti", ".lockbit", ".zepto", ".abc", ".xts", ".btc", ".ransom")
RANSOM_WORDS = ("your files have been encrypted", "your files are encrypted", "decrypt your files", "pay the ransom", "bitcoin", "recover your files", "readme for decrypt")
PATIENT_WORDS = ("patient name", "medical record", "diagnosis", "blood group", "prescription", "lab result", "nhis", "date of birth")
NOTE_NAMES = ("readme", "restore", "recover", "how to decrypt", "decrypt")
MAX_FILES = 20000
TEXT_EXT = (".txt", ".md", ".csv", ".json", ".log", ".html", ".eml")


def _sha(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def scan(target: str | Path, out_dir: str | Path, max_files: int = MAX_FILES) -> dict:
    target = Path(target)
    out_dir = Path(out_dir)
    if not target.exists():
        raise ValueError("Target path not found.")
    out_dir.mkdir(parents=True, exist_ok=True)
    case_id = "KIT-" + time.strftime("%Y%m%d-%H%M%S")
    log = CustodyLog(out_dir / "custody.jsonl")
    log.append(case_id, "received", "Scan started on %s" % target)
    files = []
    hits = {"ransom_note": [], "ransom_extension": [], "plaintext_patient_file": [], "recently_changed": []}
    now = time.time()
    count = 0
    for root, dirs, names in os.walk(target):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "__pycache__")]
        for name in names:
            if count >= max_files:
                break
            p = Path(root) / name
            if p.is_symlink() or not p.is_file():
                continue
            count += 1
            try:
                st = p.stat()
                digest = _sha(p)
            except OSError:
                continue
            low = name.lower()
            ext_hit = low.endswith(RANSOM_EXT)
            text_hit = False
            if p.suffix.lower() in TEXT_EXT and st.st_size < 512 * 1024:
                try:
                    body = p.read_bytes().decode("utf-8", errors="ignore").lower()
                except OSError:
                    body = ""
                if any(w in body for w in RANSOM_WORDS):
                    text_hit = True
                if any(w in body for w in PATIENT_WORDS):
                    hits["plaintext_patient_file"].append(str(p))
            name_is_note = any(n in low for n in NOTE_NAMES) and low.endswith(TEXT_EXT)
            if text_hit or (name_is_note and text_hit):
                hits["ransom_note"].append(str(p))
            if ext_hit:
                hits["ransom_extension"].append(str(p))
            if now - st.st_mtime < 86400:
                hits["recently_changed"].append(str(p))
            files.append({"path": str(p), "bytes": st.st_size, "mtime": int(st.st_mtime), "sha256": digest,
                          "ransom_extension": ext_hit, "ransom_text": text_hit})
        if count >= max_files:
            break
    verdict = "HOLD" if (hits["ransom_note"] or hits["ransom_extension"]) else ("CHECK" if hits["plaintext_patient_file"] else "OK")
    report = {
        "case_id": case_id, "target": str(target), "scanned_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "verdict": verdict, "files_scanned": len(files), "counts": {k: len(v) for k, v in hits.items()}, "hits": hits,
        "files": files[:2000],
    }
    (out_dir / "kit-report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    log.append(case_id, "scanned", "files=%d verdict=%s" % (len(files), verdict))
    log.append(case_id, "evidence", "Report written. sha256=%s" % _sha(out_dir / "kit-report.json"))
    report["custody_valid"] = log.verify()
    _write_pdf(report, out_dir / "kit-report.pdf", report["custody_valid"])
    return report


def _write_pdf(report: dict, path: Path, custody) -> None:
    c = canvas.Canvas(str(path), pagesize=A4)
    w, h = A4
    y = h - 60
    c.setFont("Helvetica-Bold", 14)
    c.drawString(50, y, "Hold first-response kit — machine scan")
    y -= 20
    c.setFont("Helvetica", 10)
    for line in ["Case %s   Verdict %s   Checked %s" % (report["case_id"], report["verdict"], report["scanned_at"]),
                 "Target: %s" % report["target"][:80],
                 "Files scanned: %d" % report["files_scanned"]]:
        c.drawString(50, y, line)
        y -= 15
    y -= 8
    for title, items in [("Ransom notes found", report["hits"]["ransom_note"]), ("Files with ransomware extensions", report["hits"]["ransom_extension"]),
                         ("Files with patient details in plain text", report["hits"]["plaintext_patient_file"]),
                         ("Files changed in the last 24 hours", report["hits"]["recently_changed"])]:
        c.setFont("Helvetica-Bold", 10)
        c.drawString(50, y, "%s: %d" % (title, len(items)))
        y -= 14
        c.setFont("Helvetica", 8)
        for it in items[:12]:
            if y < 60:
                c.showPage()
                y = h - 60
                c.setFont("Helvetica", 8)
            c.drawString(60, y, it[:110])
            y -= 11
        y -= 8
    if isinstance(custody, dict) and custody.get("ok"):
        c.setFont("Helvetica", 9)
        c.drawString(50, y, "Custody chain valid: %s entries" % custody.get("entries", ""))
    c.save()

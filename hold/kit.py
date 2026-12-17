"""Offline first-response kit: scan files, image a drive, scan a private network and keep a custody log."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import socket
import stat
import time
from concurrent.futures import ThreadPoolExecutor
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
DEFAULT_PORTS = (21, 22, 23, 80, 443, 445, 3389, 5900)
RISKY_PORTS = {
    21: "FTP (file transfer)", 23: "Telnet (unencrypted remote login)", 445: "SMB (Windows file sharing)",
    3389: "Remote Desktop", 5900: "VNC (remote desktop)", 3306: "MySQL database", 5432: "PostgreSQL database",
    6379: "Redis cache", 1433: "SQL Server database",
}


def _sha(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _safe_lines(c, lines, x, y, page_h, size=9, leading=12, max_y=50):
    c.setFont("Helvetica", size)
    for line in lines:
        if y < max_y:
            c.showPage()
            y = page_h - 60
            c.setFont("Helvetica", size)
        c.drawString(x, y, str(line)[:115])
        y -= leading
    return y


def scan(target: str | Path, out_dir: str | Path, max_files: int = MAX_FILES) -> dict:
    target = Path(target)
    out_dir = Path(out_dir)
    if not target.exists():
        raise ValueError("Target path not found.")
    if target.is_file():
        raise ValueError("Use a folder or mounted drive for kit scan. Use kit image for a drive or image file.")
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
    encrypted = len(hits["ransom_extension"])
    intact = max(len(files) - encrypted, 0)
    truncated = count >= max_files
    if encrypted or hits["ransom_note"]:
        confidence = "low"
        note = ("%d file(s) carry ransomware endings. Hold cannot decrypt them. Image the drive first, stop writing "
                "to it, and restore from an offline backup. A tested decryptor for the exact family may help. "
                "Intact files: %d." % (encrypted, intact))
    elif hits["plaintext_patient_file"]:
        confidence = "medium"
        note = ("No encrypted files found. %d file(s) contain patient details in plain text and need protection. "
                "Hold did not test every file for recoverability." % len(hits["plaintext_patient_file"]))
    else:
        confidence = "high"
        note = ("No ransomware endings or ransom notes found in the checked files. This does not prove every file "
                "can be recovered. Keep backups and test a restore.")
    if truncated:
        note += " Scan stopped at %d files, so more files may exist." % max_files
    recovery = {"confidence": confidence, "encrypted_files": encrypted, "intact_files": intact,
                "ransom_notes": len(hits["ransom_note"]), "note": note}
    report = {
        "case_id": case_id, "target": str(target), "scanned_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "verdict": verdict, "files_scanned": len(files), "counts": {k: len(v) for k, v in hits.items()}, "hits": hits,
        "recovery": recovery, "files": files[:2000],
    }
    (out_dir / "kit-report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    log.append(case_id, "scanned", "files=%d verdict=%s recovery_confidence=%s" % (len(files), verdict, confidence))
    log.append(case_id, "evidence", "Report written. sha256=%s" % _sha(out_dir / "kit-report.json"))
    report["custody_valid"] = log.verify()
    _write_pdf(report, out_dir / "kit-report.pdf", report["custody_valid"])
    return report


def _write_pdf(report: dict, path: Path, custody) -> None:
    c = canvas.Canvas(str(path), pagesize=A4)
    w, h = A4
    y = h - 60
    c.setFont("Helvetica-Bold", 14)
    c.drawString(50, y, "Hold first-response kit - machine scan")
    y -= 20
    c.setFont("Helvetica", 10)
    for line in ["Case %s   Verdict %s   Checked %s" % (report["case_id"], report["verdict"], report["scanned_at"]),
                 "Target: %s" % report["target"][:80],
                 "Files scanned: %d" % report["files_scanned"]]:
        c.drawString(50, y, line)
        y -= 15
    rec = report.get("recovery") or {}
    if rec:
        y -= 8
        c.setFont("Helvetica-Bold", 10)
        c.drawString(50, y, "Recovery confidence: %s" % str(rec.get("confidence", "")).upper())
        y -= 14
        y = _safe_lines(c, ["Encrypted files: %s   Intact files: %s   Ransom notes: %s" % (
            rec.get("encrypted_files", 0), rec.get("intact_files", 0), rec.get("ransom_notes", 0)),
            rec.get("note", "")], 50, y, h, size=9, leading=12)
    y -= 8
    for title, items in [("Ransom notes found", report["hits"]["ransom_note"]), ("Files with ransomware extensions", report["hits"]["ransom_extension"]),
                         ("Files with patient details in plain text", report["hits"]["plaintext_patient_file"]),
                         ("Files changed in the last 24 hours", report["hits"]["recently_changed"])]:
        c.setFont("Helvetica-Bold", 10)
        c.drawString(50, y, "%s: %d" % (title, len(items)))
        y -= 14
        y = _safe_lines(c, items[:12], 60, y, h, size=8, leading=11)
        y -= 8
    if isinstance(custody, dict) and custody.get("ok"):
        c.setFont("Helvetica", 9)
        c.drawString(50, max(45, y), "Custody chain valid: %s entries" % custody.get("entries", ""))
    c.save()


def _mounted_sources() -> set[str]:
    mounted = set()
    try:
        with open("/proc/mounts", "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                parts = line.split()
                if parts:
                    mounted.add(parts[0])
    except OSError:
        pass
    try:
        mounted.add(os.path.realpath("/proc/self/root"))
    except OSError:
        pass
    return mounted


def image(source: str | Path, out_dir: str | Path, chunk_size: int = 1024 * 1024) -> dict:
    """Make a read-only raw bit-level (DD format) copy of a drive or image file, with SHA-256 and custody log."""
    src = Path(source)
    out_dir = Path(out_dir)
    if not src.exists():
        raise ValueError("Source path not found.")
    try:
        mode = src.stat().st_mode
    except OSError as exc:
        raise ValueError("Could not read the source: %s" % exc)
    if not (stat.S_ISREG(mode) or stat.S_ISBLK(mode)):
        raise ValueError("Source must be a disk image file or a block device such as /dev/sdb.")
    try:
        resolved = src.resolve()
        if stat.S_ISBLK(mode) and (str(src) in _mounted_sources() or str(resolved) in _mounted_sources()):
            raise ValueError("That drive is mounted. Unmount it first so the image is consistent. Do not write to the drive.")
    except OSError:
        pass
    out_dir.mkdir(parents=True, exist_ok=True)
    case_id = "IMG-" + time.strftime("%Y%m%d-%H%M%S")
    dest = out_dir / ("disk-image-%s.raw" % case_id.split("-", 1)[1])
    if dest.exists():
        raise ValueError("An image with this timestamp already exists. Wait a second and run again.")
    try:
        if src.resolve() == dest.resolve():
            raise ValueError("The output file would overwrite the source.")
    except OSError:
        pass
    log = CustodyLog(out_dir / "custody.jsonl")
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    log.append(case_id, "received", "Read-only image started from %s" % src)
    h = hashlib.sha256()
    total = 0
    try:
        with open(src, "rb", buffering=0) as fin, open(dest, "wb") as fout:
            while True:
                chunk = fin.read(chunk_size)
                if not chunk:
                    break
                fout.write(chunk)
                h.update(chunk)
                total += len(chunk)
            fout.flush()
            try:
                os.fsync(fout.fileno())
            except OSError:
                pass
    except Exception as exc:
        try:
            dest.unlink()
        except OSError:
            pass
        log.append(case_id, "failed", "Image failed after %d bytes: %s" % (total, str(exc)[:200]))
        raise ValueError("Could not image the source: %s" % str(exc)[:200])
    finished = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    digest = h.hexdigest()
    log.append(case_id, "imaged", "Read-only raw image written. bytes=%d sha256=%s" % (total, digest))
    report = {
        "case_id": case_id, "source": str(src), "image": str(dest), "format": "raw (DD bit-level)",
        "bytes": total, "sha256": digest, "started_at": started, "finished_at": finished,
        "read_only": True, "note": "Raw bit-level copy. Mount it read-only for review. Store it on a separate drive.",
    }
    (out_dir / "kit-image.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    log.append(case_id, "evidence", "Image report written. sha256=%s" % _sha(out_dir / "kit-image.json"))
    report["custody_valid"] = log.verify()
    _write_image_pdf(report, out_dir / "kit-image.pdf", report["custody_valid"])
    return report


def _write_image_pdf(report: dict, path: Path, custody) -> None:
    c = canvas.Canvas(str(path), pagesize=A4)
    w, h = A4
    y = h - 60
    c.setFont("Helvetica-Bold", 14)
    c.drawString(50, y, "Hold first-response kit - disk image")
    y -= 22
    c.setFont("Helvetica", 10)
    lines = [
        "Case: %s" % report["case_id"],
        "Source: %s" % report["source"][:90],
        "Image file: %s" % report["image"][:90],
        "Format: %s" % report["format"],
        "Bytes copied: %d" % report["bytes"],
        "SHA-256: %s" % report["sha256"],
        "Started: %s   Finished: %s" % (report["started_at"], report["finished_at"]),
        report["note"],
    ]
    y = _safe_lines(c, lines, 50, y, h, size=10, leading=15)
    if isinstance(custody, dict) and custody.get("ok"):
        c.setFont("Helvetica", 9)
        c.drawString(50, max(45, y - 12), "Custody chain valid: %s entries" % custody.get("entries", ""))
    c.save()


def _parse_ports(ports) -> list[int]:
    if ports is None or ports == "":
        return list(DEFAULT_PORTS)
    if isinstance(ports, str):
        parts = [p.strip() for p in ports.split(",") if p.strip()]
    else:
        parts = [str(p) for p in ports]
    out = []
    for part in parts:
        try:
            n = int(part)
        except ValueError:
            raise ValueError("Ports must be numbers such as 22,80,443,3389.")
        if not 1 <= n <= 65535:
            raise ValueError("Ports must be between 1 and 65535.")
        if n not in out:
            out.append(n)
    if not out:
        raise ValueError("Choose at least one port.")
    if len(out) > 50:
        raise ValueError("Keep the port list to 50 ports or fewer.")
    return out


def _private_network(cidr: str):
    try:
        net = ipaddress.ip_network(str(cidr or "").strip(), strict=False)
    except ValueError:
        raise ValueError("Type a network range such as 192.168.1.0/24.")
    if net.version != 4:
        raise ValueError("Use an IPv4 network range such as 192.168.1.0/24.")
    if not (net.is_private or net.is_loopback or net.is_link_local):
        raise ValueError("Hold only scans private or local networks. Scan networks you own or have written permission to test.")
    if net.num_addresses > 256:
        raise ValueError("Keep the network scan to /24 or smaller (up to 256 addresses).")
    return net


def net_scan(cidr: str, out_dir: str | Path, ports=None, timeout: float = 0.4, workers: int = 48) -> dict:
    """Check a private IPv4 network for open common ports without logging in or changing anything."""
    net = _private_network(cidr)
    port_list = _parse_ports(ports)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    case_id = "NET-" + time.strftime("%Y%m%d-%H%M%S")
    log = CustodyLog(out_dir / "custody.jsonl")
    log.append(case_id, "received", "Network check started on %s ports=%s" % (net, ",".join(map(str, port_list))))
    hosts = [str(h) for h in (net.hosts() if net.num_addresses > 2 else [net.network_address])]

    def probe(item):
        host, port = item
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                if s.connect_ex((host, port)) == 0:
                    return {"host": host, "port": port}
        except OSError:
            pass
        return None

    jobs = [(h, p) for h in hosts for p in port_list]
    opened = []
    with ThreadPoolExecutor(max_workers=max(1, min(int(workers or 48), 96))) as pool:
        for res in pool.map(probe, jobs):
            if res:
                opened.append(res)
    opened.sort(key=lambda x: (tuple(int(p) for p in x["host"].split(".")), x["port"]))
    by_host = {}
    for item in opened:
        by_host.setdefault(item["host"], []).append(item["port"])
    findings = []
    for host, plist in sorted(by_host.items(), key=lambda kv: tuple(int(p) for p in kv[0].split("."))):
        for port in plist:
            if port in RISKY_PORTS:
                findings.append({"host": host, "port": port, "service": RISKY_PORTS[port],
                                 "severity": "high" if port in (23, 21, 445, 3389, 5900) else "medium"})
    findings.sort(key=lambda f: (0 if f["severity"] == "high" else 1, f["host"], f["port"]))
    verdict = "HOLD" if any(f["severity"] == "high" for f in findings) else ("CHECK" if findings else "OK")
    report = {
        "case_id": case_id, "network": str(net), "scanned_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "hosts_checked": len(hosts), "ports_checked": port_list, "hosts_with_open_ports": len(by_host),
        "open_ports": opened, "by_host": by_host, "findings": findings, "verdict": verdict,
        "note": "Hold checked open ports only. It did not log in, change anything or test passwords. Scan networks you own or have written permission to test.",
    }
    (out_dir / "kit-network.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    log.append(case_id, "scanned", "hosts=%d open_ports=%d verdict=%s" % (len(hosts), len(opened), verdict))
    log.append(case_id, "evidence", "Report written. sha256=%s" % _sha(out_dir / "kit-network.json"))
    report["custody_valid"] = log.verify()
    _write_net_pdf(report, out_dir / "kit-network.pdf", report["custody_valid"])
    return report


def _write_net_pdf(report: dict, path: Path, custody) -> None:
    c = canvas.Canvas(str(path), pagesize=A4)
    w, h = A4
    y = h - 60
    c.setFont("Helvetica-Bold", 14)
    c.drawString(50, y, "Hold first-response kit - network check")
    y -= 22
    c.setFont("Helvetica", 10)
    lines = [
        "Case: %s   Verdict: %s" % (report["case_id"], report["verdict"]),
        "Network: %s   Hosts checked: %d" % (report["network"], report["hosts_checked"]),
        "Ports checked: %s" % ",".join(map(str, report["ports_checked"])),
        report["note"],
    ]
    y = _safe_lines(c, lines, 50, y, h, size=9, leading=13)
    y -= 8
    c.setFont("Helvetica-Bold", 10)
    c.drawString(50, y, "Risky open services: %d" % len(report["findings"]))
    y -= 14
    rows = ["%s:%s  %s (%s)" % (f["host"], f["port"], f["service"], f["severity"]) for f in report["findings"]]
    if not rows:
        rows = ["No risky open services found in the checked ports."]
    y = _safe_lines(c, rows, 60, y, h, size=8, leading=11)
    if isinstance(custody, dict) and custody.get("ok"):
        c.setFont("Helvetica", 9)
        c.drawString(50, max(45, y - 12), "Custody chain valid: %s entries" % custody.get("entries", ""))
    c.save()

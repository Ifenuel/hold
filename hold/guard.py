"""Hold server guard: checks the health and safety of a hospital or clinic server.

This is a read-only check. It looks at logins, open network ports, firewall,
file permissions, scheduled jobs, backups and disk space, and gives the admin a
short report with the exact next step for each weak spot. It does not patch
software or scan for every possible virus.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import stat
import subprocess
import time
from pathlib import Path

SENSITIVE_PORTS = {
    21: "FTP", 23: "Telnet", 25: "SMTP", 143: "IMAP", 445: "SMB", 1433: "SQL Server",
    1521: "Oracle", 2375: "Docker API", 3306: "MySQL", 3389: "Remote Desktop",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 9200: "Elasticsearch",
    11211: "Memcached", 27017: "MongoDB",
}
RISKY_CRON = re.compile(r"(curl|wget)[^|;]*\|\s*(ba)?sh|base64\s+-d[^|;]*\|\s*sh|/dev/tcp/", re.I)


def _run(cmd: list[str], timeout: int = 5) -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return (out.stdout or "") + (out.stderr or "")
    except Exception:
        return ""


def parse_sshd(text: str) -> dict:
    out = {"permit_root_login": "", "password_authentication": "", "port": ""}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = re.split(r"\s+", line, maxsplit=1)
        if len(parts) != 2:
            continue
        key, val = parts[0].lower(), parts[1].strip().lower()
        if key == "permitrootlogin":
            out["permit_root_login"] = val
        elif key == "passwordauthentication":
            out["password_authentication"] = val
        elif key == "port":
            out["port"] = val
    return out


def parse_proc_tcp(text: str, ipv6: bool = False) -> list[dict]:
    rows = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4 or parts[3] != "0A":
            continue
        local = parts[1]
        addr_hex, port_hex = local.rsplit(":", 1)
        port = int(port_hex, 16)
        if ipv6:
            loopback = addr_hex in ("00000000000000000000000000000000", "00000000000000000000000001000000")
            any_addr = addr_hex == "00000000000000000000000000000000"
        else:
            loopback = addr_hex.startswith("0100007F")
            any_addr = addr_hex == "00000000"
        rows.append({"port": port, "loopback": loopback, "all_interfaces": any_addr})
    return rows


def risky_cron(text: str) -> list[str]:
    return [line.strip()[:160] for line in text.splitlines() if RISKY_CRON.search(line)]


def _world_writable(path: Path) -> bool:
    try:
        st = path.stat()
        return bool(st.st_mode & stat.S_IWOTH)
    except OSError:
        return False


def _world_readable(path: Path) -> bool:
    try:
        st = path.stat()
        return bool(st.st_mode & stat.S_IROTH)
    except OSError:
        return False


def _check_backup(data_dir: Path | None) -> tuple[bool, str]:
    dirs = [Path("/var/backups"), Path("/backups"), Path.home() / "hold-backups"]
    if data_dir:
        dirs.append(data_dir / "backups")
    cutoff = time.time() - 8 * 86400
    for d in dirs:
        if not d.is_dir():
            continue
        try:
            for p in d.rglob("*"):
                if p.is_file() and p.suffix.lower() in (".bak", ".enc", ".gpg", ".age", ".zip", ".tar", ".gz"):
                    if p.stat().st_mtime >= cutoff:
                        return True, str(p)
        except OSError:
            continue
    return False, ""


def scan(
    data_dir: str | Path | None = None,
    backup_dirs: list[str] | None = None,
    root: str = "/",
    firewall_override: bool | None = None,
) -> dict:
    rootp = Path(root)
    findings: list[dict] = []

    def add(severity: str, title: str, detail: str, advice: str) -> None:
        findings.append({"severity": severity, "title": title, "detail": detail, "advice": advice})

    # SSH settings
    sshd = rootp / "etc/ssh/sshd_config"
    if sshd.exists():
        cfg = parse_sshd(sshd.read_text(errors="ignore"))
        if cfg["permit_root_login"] == "yes":
            add("high", "Root can sign in over SSH", "PermitRootLogin is set to yes.",
                "In /etc/ssh/sshd_config set PermitRootLogin no, then restart ssh.")
        if cfg["password_authentication"] == "yes":
            add("medium", "SSH accepts passwords", "PasswordAuthentication is set to yes.",
                "Use SSH keys and set PasswordAuthentication no.")
    else:
        add("low", "No SSH config found", "This machine does not show /etc/ssh/sshd_config.",
            "If you do not use SSH, skip this. If you do, install OpenSSH and review its config.")

    # Open ports
    listeners: list[dict] = []
    for name, ipv6 in (("tcp", False), ("tcp6", True)):
        p = rootp / "proc/net" / name
        if p.exists():
            try:
                listeners += parse_proc_tcp(p.read_text(), ipv6)
            except OSError:
                pass
    seen_ports = sorted({r["port"] for r in listeners})
    for row in listeners:
        port = row["port"]
        if port in SENSITIVE_PORTS and not row["loopback"]:
            add("high", "Sensitive service open on the network: %s (port %d)" % (SENSITIVE_PORTS[port], port),
                "This port is listening on all network addresses.",
                "Bind it to 127.0.0.1 or block it with the firewall: sudo ufw deny %d" % port)

    # Firewall
    if firewall_override is not None:
        firewall_on = firewall_override
    else:
        fw_on = False
        out = _run(["ufw", "status"])
        if "Status: active" in out:
            fw_on = True
        if not fw_on and os.path.exists("/etc/nftables.conf"):
            fw_on = bool(re.search(r"\bchain\b", Path("/etc/nftables.conf").read_text(errors="ignore")))
        if not fw_on:
            out = _run(["iptables", "-S"])
            fw_on = "ACCEPT" not in out and ("DROP" in out or "REJECT" in out)
        firewall_on = fw_on
    if not firewall_on:
        add("high", "No firewall is active", "Ports on this server are open unless each service blocks them.",
            "Install and turn on one firewall: sudo apt install ufw && sudo ufw enable")

    # Empty password accounts and world writable sensitive files
    shadow = rootp / "etc/shadow"
    if shadow.exists() and os.access(shadow, os.R_OK):
        for line in shadow.read_text(errors="ignore").splitlines():
            parts = line.split(":")
            if len(parts) > 1 and parts[1] == "":
                add("high", "Account with no password: %s" % parts[0], "The password field is empty.",
                    "Lock the account or set a strong password: sudo passwd -l %s" % parts[0])
    for rel in ("etc/passwd", "etc/shadow", "etc/hosts", "etc/cron.d"):
        p = rootp / rel
        if p.exists() and _world_writable(p):
            add("high", "Any user can write to /%s" % rel, "The file is world-writable.",
                "Fix the mode: sudo chmod 644 /%s" % rel)

    # Cron jobs that download and run code
    cron_paths = [rootp / "etc/crontab", rootp / "etc/cron.d", rootp / "var/spool/cron"]
    for base in cron_paths:
        files = []
        if base.is_dir():
            files = [p for p in base.rglob("*") if p.is_file()]
        elif base.exists():
            files = [base]
        for f in files:
            try:
                hits = risky_cron(f.read_text(errors="ignore"))
            except OSError:
                continue
            if hits:
                add("high", "Cron job downloads and runs code", "%s: %s" % (f, hits[0]),
                    "Remove the job after checking it: sudo crontab -e")

    # Hold data folder permissions and encrypted backup age
    if data_dir:
        d = Path(data_dir)
        if d.exists() and _world_readable(d):
            add("medium", "Hold data folder is readable by all users", "%s has world read permission." % d,
                "Restrict it: chmod 700 %s" % d)
        envf = Path(".env")
        if envf.exists() and _world_readable(envf):
            add("medium", ".env file is readable by all users", "Secrets in .env can be read by any local user.",
                "Run: chmod 600 .env")
    dirs = [Path(x) for x in backup_dirs] if backup_dirs else []
    have_backup, backup_path = _check_backup(Path(data_dir) if data_dir else None)
    for d in dirs:
        if not have_backup and d.is_dir():
            cutoff = time.time() - 8 * 86400
            for p in d.rglob("*"):
                if p.is_file() and p.stat().st_mtime >= cutoff:
                    have_backup, backup_path = True, str(p)
                    break
    if not have_backup:
        add("medium", "No recent backup found", "No backup file newer than 8 days was found in the usual folders.",
            "Run: python -m hold.cli vault backup backup.enc --copy-to /var/backups/hold")

    # Disk space
    try:
        usage = shutil.disk_usage(str(data_dir) if data_dir and Path(data_dir).exists() else "/")
        pct = round(usage.used * 100 / usage.total, 1)
        if pct >= 85:
            add("medium", "Disk almost full", "Disk is %s%% full." % pct,
                "Free space or attach a new disk before backups fail.")
    except OSError:
        pct = None

    # Update hygiene
    if (rootp / "var/run/reboot-required").exists():
        add("low", "Server needs a restart for updates", "A system update is waiting for a reboot.",
            "Plan a restart when no one is using the system: sudo reboot")
    if not (rootp / "etc/apt/apt.conf.d").exists() or not any(
        "Unattended-Upgrade" in p.name for p in (rootp / "etc/apt/apt.conf.d").glob("*") if p.is_file()
    ):
        add("low", "Automatic security updates are not set", "I did not find unattended security updates.",
            "Turn them on: sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades")

    score = 100
    for f in findings:
        score -= {"high": 20, "medium": 8, "low": 3}[f["severity"]]
    score = max(0, score)
    if any(f["severity"] == "high" for f in findings):
        verdict = "AT RISK"
    elif score < 88:
        verdict = "CHECK"
    else:
        verdict = "OK"
    return {
        "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host": socket.gethostname(),
        "verdict": verdict,
        "score": score,
        "listening_ports": seen_ports,
        "disk_percent": pct,
        "good_backup": backup_path,
        "findings": findings,
    }


def write_pdf(report: dict, path: str | Path) -> None:
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas

    c = canvas.Canvas(str(path), pagesize=A4)
    w, h = A4
    y = h - 55
    c.setFont("Helvetica-Bold", 16)
    c.drawString(48, y, "Hold server guard report")
    y -= 20
    c.setFont("Helvetica", 9.5)
    c.drawString(48, y, "Host: %s   Checked: %s   Verdict: %s   Score: %s/100" % (
        report["host"], report["checked_at"], report["verdict"], report["score"]))
    y -= 22
    if not report["findings"]:
        c.drawString(48, y, "No weak spots found by the checks in this report.")
    for f in report["findings"]:
        if y < 80:
            c.showPage()
            y = h - 55
            c.setFont("Helvetica", 9.5)
        c.setFont("Helvetica-Bold", 11)
        c.drawString(48, y, "[%s] %s" % (f["severity"].upper(), f["title"][:80]))
        y -= 14
        c.setFont("Helvetica", 9.5)
        c.drawString(56, y, f["detail"][:110])
        y -= 13
        c.drawString(56, y, "Next step: " + f["advice"][:105])
        y -= 22
    c.save()


def main_cli(args) -> int:
    rep = scan(data_dir=args.data_dir, backup_dirs=args.backup_dir or None, firewall_override=(True if args.assume_firewall else None))
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print("Server guard: %s  score %s/100  host %s" % (rep["verdict"], rep["score"], rep["host"]))
        for f in rep["findings"]:
            print("  [%s] %s — %s" % (f["severity"].upper(), f["title"], f["advice"]))
        if not rep["findings"]:
            print("  No weak spots found by these checks.")
    if args.out:
        out = Path(args.out)
        suffix = out.suffix.lower()
        if suffix == ".json":
            out.write_text(json.dumps(rep, indent=2), encoding="utf-8")
        elif suffix == ".pdf":
            write_pdf(rep, out)
        else:
            out.write_text(json.dumps(rep, indent=2), encoding="utf-8")
        print("Report written to %s" % out)
    return 0 if rep["verdict"] == "OK" else 2

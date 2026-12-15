"""Read-only check of one computer for exposed browser stores, risky startup items and remote tools.

This is a local audit. It does not decrypt cookies or passwords, does not stop
a running program and does not watch files in the background.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path

from .filescan import DANGEROUS_SCRIPT_MARKERS

_BROWSER_GLOBS = (
    ".config/google-chrome/*/Cookies", ".config/google-chrome/*/Login Data",
    ".config/chromium/*/Cookies", ".config/chromium/*/Login Data",
    ".config/microsoft-edge/*/Cookies", ".config/microsoft-edge/*/Login Data",
    ".config/BraveSoftware/Brave-Browser/*/Cookies", ".config/BraveSoftware/Brave-Browser/*/Login Data",
    ".mozilla/firefox/*/cookies.sqlite", ".mozilla/firefox/*/logins.json",
    "Library/Application Support/Google/Chrome/*/Cookies", "Library/Application Support/Google/Chrome/*/Login Data",
    "Library/Application Support/Microsoft Edge/*/Cookies", "Library/Application Support/Microsoft Edge/*/Login Data",
    "Library/Application Support/BraveSoftware/Brave-Browser/*/Cookies",
    "AppData/Local/Google/Chrome/User Data/*/Network/Cookies",
    "AppData/Local/Google/Chrome/User Data/*/Login Data",
    "AppData/Local/Microsoft/Edge/User Data/*/Network/Cookies",
)
_REMOTE_TOOLS = ("anydesk", "teamviewer", "rustdesk", "screenshare", "vncserver", "x11vnc")
_MINERS = ("xmrig", "minerd", "cpuminer", "ethminer")


def _f(code: str, severity: str, title: str, detail: str, advice: str) -> dict:
    return {"code": code, "severity": severity, "title": title, "detail": detail, "advice": advice}


def audit_endpoint(home: str | None = None, proc_dir: str = "/proc") -> dict:
    h = Path(home or Path.home())
    findings: list[dict] = []
    stores: list[dict] = []
    for pat in _BROWSER_GLOBS:
        for p in h.glob(pat):
            if not p.is_file():
                continue
            rel = str(p.relative_to(h))
            try:
                mode = stat.S_IMODE(p.stat().st_mode)
            except Exception:
                mode = 0
            world = bool(mode & stat.S_IROTH)
            stores.append({"path": rel, "world_readable": world})
            if world:
                findings.append(_f("endpoint_world_readable", "high", "A browser cookie or password file is readable by other users",
                                   "%s can be read by other accounts on this computer." % rel,
                                   "Remove access for other users now and sign out of sites you do not use. Change important passwords from a trusted device."))
    for d in (".password-store", ".config/1password", "Library/Application Support/1Password"):
        if (h / d).exists():
            stores.append({"path": d, "world_readable": False})
    # Startup entries that carry active script markers.
    autostart = list((h / ".config/autostart").glob("*.desktop")) if (h / ".config/autostart").exists() else []
    for p in autostart[:50]:
        try:
            raw = p.read_bytes()[:200_000].lower()
        except Exception:
            continue
        hit = next((m for m in DANGEROUS_SCRIPT_MARKERS if m in raw), None)
        if hit:
            findings.append(_f("endpoint_startup_script", "high", "A startup item carries an active script",
                               "%s runs at login and contains %s." % (p.name, hit.decode("latin1", errors="ignore")),
                               "Remove the startup item unless you trust it. Check it with an IT team."))
    # Running processes. This reads /proc on Linux only.
    checked = 0
    proc_path = Path(proc_dir)
    if proc_path.exists():
        for p in proc_path.iterdir():
            if not p.name.isdigit():
                continue
            try:
                cmd = (p / "cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="ignore").strip().lower()
            except Exception:
                continue
            if not cmd:
                continue
            checked += 1
            if any(t in cmd for t in _REMOTE_TOOLS):
                findings.append(_f("endpoint_remote_tool", "medium", "A remote control tool is running",
                                   "Process %s is running (%s)." % (p.name, cmd[:120]),
                                   "If you did not start it, close it and check this computer. Ask your IT team to review remote access."))
            elif any(t in cmd for t in _MINERS):
                findings.append(_f("endpoint_miner", "high", "A crypto miner program is running",
                                   "Process %s looks like a miner (%s)." % (p.name, cmd[:120]),
                                   "Stop it and check how it started. Run a full scan with an antivirus tool."))
            elif "remote-debugging-port" in cmd:
                findings.append(_f("endpoint_browser_debug", "medium", "A browser is running with remote debugging open",
                                   "Process %s has a debug port open." % p.name,
                                   "Close the browser and start it normally. Any local program can control a debug browser."))
    findings = list({f["code"]: f for f in sorted(findings, key=lambda x: {"high": 0, "medium": 1, "low": 2}.get(x["severity"], 3))}.values())
    verdict = "HOLD" if any(f["severity"] == "high" for f in findings) else ("CHECK" if findings else "OK")
    return {"verdict": verdict, "findings": findings, "stores": stores[:40], "processes_checked": checked,
            "note": "Hold read local file metadata and process names only. It did not decrypt cookies or passwords, did not change files and cannot stop a running program. For live protection, use a managed endpoint security tool."}

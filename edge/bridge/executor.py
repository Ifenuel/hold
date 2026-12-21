"""Run queued response actions on a Hold Edge host.

Every action is an allowlisted command built as an argv list. No shell is used.
Dry-run is the default. Set HOLD_EDGE_DRY_RUN=0 only after you test the host.
"""
from __future__ import annotations

import ipaddress
import re
import shutil
import subprocess

ALLOWED = ("block_ip", "kill_process", "disable_user")
_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")


class ActionError(Exception):
    pass


def build_command(action: str, target: str = "", params: dict | None = None) -> list[str]:
    """Return the argv for one action, or raise ActionError. Pure function, easy to test."""
    action = (action or "").strip().lower()
    params = params or {}
    target = (target or "").strip()
    if action == "block_ip":
        ip = str(params.get("ip") or target).strip()
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            raise ActionError("block_ip needs a valid IP address, not a host name.")
        exe = shutil.which("iptables") or "iptables"
        return [exe, "-I", "INPUT", "-s", ip, "-j", "DROP"]
    if action == "kill_process":
        pid_raw = params.get("pid", target)
        try:
            pid = int(str(pid_raw).strip())
        except (TypeError, ValueError):
            raise ActionError("kill_process needs a number PID.")
        if pid <= 1 or pid == 999999:
            raise ActionError("Refusing to stop PID 1 or an invalid PID.")
        exe = shutil.which("kill") or "kill"
        return [exe, "-TERM", str(pid)]
    if action == "disable_user":
        user = str(params.get("user") or target).strip().lower()
        if not _USER_RE.match(user) or user in ("root", "sudo", "admin"):
            raise ActionError("disable_user needs a normal local user name.")
        exe = shutil.which("usermod") or "usermod"
        return [exe, "-L", user]
    raise ActionError("Action %s is not allowed on the Edge host." % (action or "empty"))


def run_action(action: str, target: str = "", params: dict | None = None, dry_run: bool = True,
               runner=subprocess.run) -> dict:
    """Build and run one action. Dry-run reports the command without running it."""
    try:
        cmd = build_command(action, target, params)
    except ActionError as exc:
        return {"ok": False, "dry_run": dry_run, "result": str(exc)}
    if dry_run:
        return {"ok": True, "dry_run": True, "result": "dry run: " + " ".join(cmd)}
    try:
        proc = runner(cmd, capture_output=True, text=True, timeout=30)
    except Exception as exc:
        return {"ok": False, "dry_run": False, "result": "%s: %s" % (type(exc).__name__, str(exc)[:200])}
    out = (proc.stderr or proc.stdout or "").strip()[:400]
    ok = proc.returncode == 0
    return {"ok": ok, "dry_run": False, "result": out or ("done" if ok else "command failed with code %s" % proc.returncode)}

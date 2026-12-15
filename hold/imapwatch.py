"""Mailbox watcher: read unread mail over IMAP, check it with Hold, move risky mail to folders."""
from __future__ import annotations

import os
import time
from email.header import decode_header, make_header
from email.message import EmailMessage
from email import policy

from .service import DailyLimitError


def _subject(raw: bytes) -> str:
    try:
        msg = EmailMessage()
        msg.set_content("")
        return ""
    except Exception:
        return ""


def watch_once(hold, conn, limit: int = 30, hold_folder: str = "Hold/Hold", check_folder: str = "Hold/Review") -> dict:
    """conn is an open imaplib-like object already logged in. Returns a summary."""
    conn.select("INBOX")
    _ensure_folder(conn, hold_folder)
    _ensure_folder(conn, check_folder)
    kind, data = conn.search(None, "UNSEEN")
    ids = (data[0] or b"").split() if data and data[0] else []
    ids = ids[-limit:]
    out = {"seen": len(ids), "hold": [], "check": [], "ok": []}
    for num in ids:
        typ, parts = conn.fetch(num, "(RFC822)")
        raw = b""
        for part in parts or []:
            if isinstance(part, tuple) and len(part) > 1 and isinstance(part[1], (bytes, bytearray)):
                raw = bytes(part[1])
        if not raw:
            continue
        try:
            report = hold.check(raw, "mailbox-%s.eml" % num.decode())
        except DailyLimitError:
            out["limited"] = True
            break
        entry = {"case_id": report["case_id"], "verdict": report["verdict"], "subject": report["email"].get("subject", ""),
                 "from": report["email"].get("from_addr", ""), "score": report["score"]}
        if report["verdict"] == "HOLD":
            conn.copy(num, hold_folder)
            _flag(conn, num)
            out["hold"].append(entry)
        elif report["verdict"] == "CHECK":
            conn.copy(num, check_folder)
            _flag(conn, num)
            out["check"].append(entry)
        else:
            out["ok"].append(entry)
    return out


def _ensure_folder(conn, folder: str) -> None:
    try:
        typ, _ = conn.list('""', folder)
        if typ != "OK" or not _:
            conn.create('"%s"' % folder)
    except Exception:
        try:
            conn.create('"%s"' % folder)
        except Exception:
            pass


def _flag(conn, num) -> None:
    try:
        conn.store(num, "+FLAGS", "(\\Deleted)")
    except Exception:
        pass


def connect_from_env():
    import imaplib

    host = os.environ.get("HOLD_IMAP_HOST", "")
    user = os.environ.get("HOLD_IMAP_USER", "")
    password = os.environ.get("HOLD_IMAP_PASSWORD", "")
    port = int(os.environ.get("HOLD_IMAP_PORT", "993"))
    if not host or not user or not password:
        raise SystemExit("Set HOLD_IMAP_HOST, HOLD_IMAP_USER and HOLD_IMAP_PASSWORD first.")
    conn = imaplib.IMAP4_SSL(host, port) if os.environ.get("HOLD_IMAP_NO_SSL", "") != "1" else imaplib.IMAP4(host, port)
    conn.login(user, password)
    return conn

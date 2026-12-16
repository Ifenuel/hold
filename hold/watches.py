"""Run organisation watches: mailbox IMAP checks and lookalike domain radar."""
from __future__ import annotations

import email
import imaplib
import json

from .radar import radar
from .team import TeamError


def _extract_rfc822(data) -> bytes:
    for part in data or []:
        if isinstance(part, tuple) and len(part) > 1 and isinstance(part[1], (bytes, bytearray)):
            return bytes(part[1])
    return b""


def _header(raw: bytes, name: str) -> str:
    try:
        msg = email.message_from_bytes(raw)
        return str(msg.get(name, "") or "")
    except Exception:
        return ""


def _connect_imap(cfg: dict):
    host = cfg.get("host", "")
    port = int(cfg.get("port", 993))
    user = cfg.get("username", "")
    password = cfg.get("password", "")
    if not host or not user or not password:
        raise TeamError("Mailbox watch is missing the server, username or app password.")
    if port == 993:
        conn = imaplib.IMAP4_SSL(host, port, timeout=20)
    else:
        conn = imaplib.IMAP4(host, port, timeout=20)
        try:
            conn.starttls()
        except Exception:
            pass
    conn.login(user, password)
    return conn


def _unseen_uids(conn) -> list[int]:
    typ, data = conn.uid("search", None, "UNSEEN")
    ids = []
    if typ == "OK" and data:
        for chunk in data:
            if isinstance(chunk, bytes):
                for bit in chunk.split():
                    try:
                        ids.append(int(bit))
                    except ValueError:
                        pass
    return sorted(set(ids))


def _run_mailbox(hold, team, org, watch, imap_factory=None) -> dict:
    cfg = watch.get("config_data") or {}
    try:
        state = json.loads(watch.get("state") or "{}")
    except Exception:
        state = {}
    last_uid = int(state.get("last_uid") or 0)
    conn = None
    try:
        conn = imap_factory(cfg) if imap_factory else _connect_imap(cfg)
        try:
            conn.select("INBOX")
        except Exception:
            pass
        uids = sorted([u for u in _unseen_uids(conn) if u > last_uid], reverse=True)[:20]
        if not uids:
            team.update_watch(watch["id"], "ok", "No new unread mail.", state={"last_uid": last_uid})
            return {"checked": 0, "alerts": 0, "limited": False}

        checked = 0
        alerts = 0
        limited = False
        for uid in uids:
            typ, data = conn.uid("fetch", str(uid), "(RFC822)")
            raw = _extract_rfc822(data) if typ == "OK" else b""
            if not raw:
                last_uid = max(last_uid, uid)
                continue
            try:
                team.consume_check(org["id"])
            except TeamError as exc:
                limited = True
                team.update_watch(watch["id"], "limit", str(exc), state={"last_uid": last_uid})
                break
            report = hold.check(raw, "mailbox-uid-%s.eml" % uid, org_id=org["id"])
            checked += 1
            last_uid = max(last_uid, uid)
            if report["verdict"] in ("HOLD", "CHECK"):
                subject = report.get("email", {}).get("subject", "") or "(no subject)"
                sender = report.get("email", {}).get("from_addr", "") or "unknown sender"
                body = "%s — from %s. Score %s. Case %s." % (subject, sender, report.get("score"), report.get("case_id"))
                team.add_alert(org["id"], report["case_id"], "mailbox", report["verdict"],
                               "%s email: %s" % (report["verdict"], subject[:180]), body)
                alerts += 1
        if not limited:
            team.update_watch(watch["id"], "ok", "Checked %d new mail, %d alert%s." % (checked, alerts, "" if alerts == 1 else "s"),
                              state={"last_uid": last_uid})
        return {"checked": checked, "alerts": alerts, "limited": limited}
    finally:
        if conn is not None:
            try:
                conn.logout()
            except Exception:
                pass


def _run_domain(team, org, watch, lookup=None) -> dict:
    cfg = watch.get("config_data") or {}
    domain = (cfg.get("domain") or "").strip().lower()
    if not domain:
        raise TeamError("Domain watch has no domain.")
    try:
        state = json.loads(watch.get("state") or "{}")
    except Exception:
        state = {}
    known = set(state.get("known") or [])
    res = radar(domain, lookup=lookup)
    found = res.get("found") or []
    new = [f for f in found if f.get("domain") not in known]
    for f in new:
        age = f.get("age_days")
        severity = "high" if (isinstance(age, int) and age < 30) else "medium"
        created = (f.get("created") or "")[:10]
        body = "Found a registered domain like %s: %s. Registered %s%s. Registrar: %s." % (
            domain, f.get("domain"), created or "date unknown",
            ", about %d days old" % age if isinstance(age, int) else "",
            f.get("registrar") or "unknown")
        team.add_alert(org["id"], "", "domain", severity, "Lookalike domain: %s" % f.get("domain"), body)
    all_found = sorted({f.get("domain") for f in found if f.get("domain")} | known)
    team.update_watch(watch["id"], "ok", "%d variants checked, %d new lookalike%s." % (
        res.get("checked", 0), len(new), "" if len(new) == 1 else "s"), state={"known": all_found})
    return {"checked": res.get("checked", 0), "new_domains": len(new), "alerts": len(new)}


def run_watch(hold, team, org, watch: dict, online: bool = True, imap_factory=None, lookup=None) -> dict:
    kind = watch.get("kind")
    if kind == "mailbox":
        return _run_mailbox(hold, team, org, watch, imap_factory=imap_factory)
    if kind == "domain":
        if lookup is None and not online:
            raise TeamError("Network checks are off, so the domain watch cannot run.")
        return _run_domain(team, org, watch, lookup=lookup)
    raise TeamError("Unknown watch type: %s" % kind)

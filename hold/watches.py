"""Run organisation watches: mailbox IMAP checks and lookalike domain radar."""
from __future__ import annotations

import email
import imaplib
import json
from email.header import decode_header, make_header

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


def _read_header(msg, name: str) -> str:
    raw = str(msg.get(name, "") or "")
    try:
        return str(make_header(decode_header(raw))) if raw else ""
    except Exception:
        return raw


def friendly_imap_error(exc, host: str = "") -> str:
    """Turn an IMAP failure into clear steps a phone user can follow."""
    raw = str(exc or "")
    low = raw.lower()
    h = (host or "").strip().lower()
    is_gmail = h.endswith("gmail.com") or h.endswith("googlemail.com") or "gmail" in h
    auth_fail = any(x in low for x in ("authenticationfailed", "invalid credentials", "authentication failed",
                                        "login failed", "auth failed", "application-specific password",
                                        "invalid login", "username and password not accepted"))
    if auth_fail:
        if is_gmail:
            return ("Gmail rejected the username or app password. Use a 16-letter Google app password, "
                    "not your normal Gmail password. Turn on 2-Step Verification, create an app password at "
                    "myaccount.google.com/apppasswords, then remove this watch and add it again with the new code.")
        return ("The mail server rejected the username or app password. Check the server, username and app password, "
                "then remove this watch and add it again.")
    if any(x in low for x in ("timed out", "timeout", "connection refused", "name or service not known",
                               "temporary failure in name resolution", "network is unreachable", "nodename nor servname")):
        return ("Could not reach the mail server at %s. Check the server name and port, and check the phone's "
                "internet connection." % (h or "the saved address"))
    if "certificate" in low or "ssl" in low or "tls" in low:
        return ("The secure connection to the mail server failed. Use port 993 with SSL/TLS for Gmail and most "
                "mail servers, then try again.")
    if is_gmail and ("b'[" in raw or "imap" in low):
        return ("Gmail sign-in failed. Use a 16-letter Google app password, not your normal Gmail password. "
                "Create one at myaccount.google.com/apppasswords, then remove this watch and add it again.")
    return "Could not sign in to the mail server. Check the server, port, username and app password."


def _connect_imap(cfg: dict):
    host = (cfg.get("host", "") or "").strip().lower()
    port = int(cfg.get("port", 993))
    user = (cfg.get("username", "") or "").strip()
    password = cfg.get("password", "") or ""
    if not host or not user or not password:
        raise TeamError("Mailbox watch is missing the server, username or app password.")
    is_gmail = host.endswith("gmail.com") or host.endswith("googlemail.com")
    if is_gmail:
        # Google shows app passwords in groups of four with spaces. Remove them.
        password = password.strip().replace(" ", "")
    try:
        if port == 993:
            conn = imaplib.IMAP4_SSL(host, port, timeout=20)
        else:
            conn = imaplib.IMAP4(host, port, timeout=20)
            try:
                conn.starttls()
            except Exception:
                pass
    except Exception as exc:
        raise TeamError(friendly_imap_error(exc, host)) from exc
    try:
        conn.login(user, password)
    except imaplib.IMAP4.error as exc:
        try:
            conn.logout()
        except Exception:
            pass
        raise TeamError(friendly_imap_error(exc, host)) from exc
    except Exception as exc:
        try:
            conn.logout()
        except Exception:
            pass
        raise TeamError(friendly_imap_error(exc, host)) from exc
    return conn


def _search_uids(conn, criterion: str = "UNSEEN") -> list[int]:
    typ, data = conn.uid("search", None, criterion)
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


def _unseen_uids(conn) -> list[int]:
    return _search_uids(conn, "UNSEEN")


def _fetch_raw(conn, uid: int) -> bytes:
    typ, data = conn.uid("fetch", str(uid), "(RFC822)")
    return _extract_rfc822(data) if typ == "OK" else b""


def _mail_result(hold, team, org, raw: bytes, uid: int, source: str = "mailbox") -> dict:
    report = hold.check(raw, "mailbox-uid-%s.eml" % uid, org_id=org["id"])
    if report["verdict"] in ("HOLD", "CHECK"):
        subject = report.get("email", {}).get("subject", "") or "(no subject)"
        sender = report.get("email", {}).get("from_addr", "") or "unknown sender"
        body = "%s — from %s. Score %s. Case %s." % (subject, sender, report.get("score"), report.get("case_id"))
        team.add_alert(org["id"], report["case_id"], source, report["verdict"],
                       "%s email: %s" % (report["verdict"], subject[:180]), body)
    return report


def _run_mailbox(hold, team, org, watch, imap_factory=None) -> dict:
    cfg = watch.get("config_data") or {}
    scope = (cfg.get("scope") or "unread").lower()
    try:
        state = json.loads(watch.get("state") or "{}")
    except Exception:
        state = {}
    conn = None
    try:
        conn = imap_factory(cfg) if imap_factory else _connect_imap(cfg)
        try:
            conn.select("INBOX")
        except Exception:
            pass
        if scope == "all":
            return _run_mailbox_all(hold, team, org, watch, conn, state)
        last_uid = int(state.get("last_uid") or 0)
        uids = sorted([u for u in _unseen_uids(conn) if u > last_uid], reverse=True)[:20]
        if not uids:
            team.update_watch(watch["id"], "ok", "No new unread mail.", state={"last_uid": last_uid})
            return {"checked": 0, "alerts": 0, "limited": False}

        checked = 0
        alerts = 0
        limited = False
        for uid in uids:
            raw = _fetch_raw(conn, uid)
            if not raw:
                last_uid = max(last_uid, uid)
                continue
            try:
                team.consume_check(org["id"])
            except TeamError as exc:
                limited = True
                team.update_watch(watch["id"], "limit", str(exc), state={"last_uid": last_uid})
                break
            report = _mail_result(hold, team, org, raw, uid)
            checked += 1
            last_uid = max(last_uid, uid)
            if report["verdict"] in ("HOLD", "CHECK"):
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


def _run_mailbox_all(hold, team, org, watch, conn, state: dict) -> dict:
    uids = _search_uids(conn, "ALL")
    if not uids:
        team.update_watch(watch["id"], "ok", "No mail found in the inbox.", state=state)
        return {"checked": 0, "alerts": 0, "limited": False, "older_left": 0}
    last_uid = int(state.get("last_uid") or 0)
    old_cursor = state.get("old_cursor")
    if last_uid <= 0:
        last_uid = max(uids)
    if old_cursor is None:
        old_cursor = max(uids) + 1
    old_cursor = int(old_cursor)
    new_uids = sorted([u for u in uids if u > last_uid])
    old_uids = sorted([u for u in uids if u < old_cursor], reverse=True)
    queue = [("new", u) for u in new_uids] + [("old", u) for u in old_uids][:20]
    queue = queue[:20]
    cur_state = {"last_uid": last_uid, "old_cursor": old_cursor}
    checked = 0
    alerts = 0
    limited = False
    for kind, uid in queue:
        raw = _fetch_raw(conn, uid)
        if not raw:
            if kind == "new":
                cur_state["last_uid"] = max(int(cur_state["last_uid"]), uid)
            else:
                cur_state["old_cursor"] = min(int(cur_state["old_cursor"]), uid)
            continue
        try:
            team.consume_check(org["id"])
        except TeamError as exc:
            limited = True
            team.update_watch(watch["id"], "limit", str(exc), state=cur_state)
            break
        report = _mail_result(hold, team, org, raw, uid)
        checked += 1
        if report["verdict"] in ("HOLD", "CHECK"):
            alerts += 1
        if kind == "new":
            cur_state["last_uid"] = max(int(cur_state["last_uid"]), uid)
        else:
            cur_state["old_cursor"] = min(int(cur_state["old_cursor"]), uid)
    older_left = sum(1 for u in uids if u < int(cur_state["old_cursor"]))
    new_left = sum(1 for u in uids if u > int(cur_state["last_uid"]))
    if not limited:
        msg = "Checked %d mail, %d alert%s." % (checked, alerts, "" if alerts == 1 else "s")
        if older_left:
            msg += " %d older mail left." % older_left
        elif new_left:
            msg += " %d new mail waits for the next run." % new_left
        else:
            msg += " All mail checked."
        team.update_watch(watch["id"], "ok", msg, state=cur_state)
    return {"checked": checked, "alerts": alerts, "limited": limited, "older_left": older_left, "new_left": new_left}


def _parse_uid_data(data) -> list[int]:
    ids = []
    if not data:
        return ids
    for chunk in data:
        if isinstance(chunk, bytes):
            for bit in chunk.split():
                try:
                    ids.append(int(bit))
                except ValueError:
                    pass
    return ids


def _search_uids_text(conn, q: str = "") -> list[int]:
    """Return UIDs matching a sender or subject search, newest first for callers."""
    q = (q or "").strip()
    if not q:
        return _search_uids(conn, "ALL")
    safe = q.replace("\\", "\\\\").replace('"', '\\"')
    try:
        typ, data = conn.uid("search", None, "OR", "FROM", '"%s"' % safe, "SUBJECT", '"%s"' % safe)
    except Exception:
        typ, data = "NO", []
    if typ != "OK":
        return _search_uids(conn, "ALL")
    return _parse_uid_data(data)


def _mailbox_page(conn, page: int = 1, per_page: int = 20, q: str = "") -> dict:
    per_page = max(1, min(int(per_page or 20), 50))
    uids = sorted(set(_search_uids_text(conn, q)), reverse=True)
    total = len(uids)
    pages = max(1, (total + per_page - 1) // per_page) if total else 1
    try:
        page = int(page or 1)
    except (TypeError, ValueError):
        page = 1
    page = max(1, min(page, pages))
    start = (page - 1) * per_page
    out = []
    for uid in uids[start:start + per_page]:
        raw = b""
        try:
            typ, data = conn.uid("fetch", str(uid), "(BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])")
            if typ == "OK":
                raw = _extract_rfc822(data)
        except Exception:
            raw = b""
        msg = email.message_from_bytes(raw)
        out.append({
            "uid": uid,
            "from": _read_header(msg, "From") or "Unknown sender",
            "subject": _read_header(msg, "Subject") or "(no subject)",
            "date": _read_header(msg, "Date"),
        })
    return {"messages": out, "total": total, "page": page, "pages": pages,
            "per_page": per_page, "q": (q or "").strip()}


def list_mailbox(conn, limit: int = 15, page: int = 1, q: str = "") -> dict:
    return _mailbox_page(conn, page, limit, q)


def browse_mailbox_page(watch: dict, page: int = 1, per_page: int = 20, q: str = "",
                        imap_factory=None) -> dict:
    cfg = watch.get("config_data") or {}
    conn = imap_factory(cfg) if imap_factory else _connect_imap(cfg)
    try:
        try:
            conn.select("INBOX")
        except Exception:
            pass
        return _mailbox_page(conn, page, per_page, q)
    finally:
        try:
            conn.logout()
        except Exception:
            pass


def browse_mailbox(watch: dict, imap_factory=None, limit: int = 15) -> list[dict]:
    return browse_mailbox_page(watch, 1, limit, "", imap_factory=imap_factory)["messages"]


def check_mailbox_uid(hold, team, org, watch: dict, uid: int, imap_factory=None) -> dict:
    cfg = watch.get("config_data") or {}
    conn = imap_factory(cfg) if imap_factory else _connect_imap(cfg)
    try:
        try:
            conn.select("INBOX")
        except Exception:
            pass
        raw = _fetch_raw(conn, int(uid))
        if not raw:
            raise TeamError("This mail could not be read from the inbox. It may have been moved or deleted.")
        team.consume_check(org["id"])
        return _mail_result(hold, team, org, raw, int(uid))
    finally:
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


def _run_cloud(hold, team, org, watch, provider: str, client_factory=None) -> dict:
    """Check new mail in a Microsoft 365 or Google Workspace mailbox."""
    from .mailcloud import client_for

    cfg = watch.get("config_data") or {}
    scope = (cfg.get("scope") or "unread").lower()
    try:
        state = json.loads(watch.get("state") or "{}")
    except Exception:
        state = {}
    seen = [str(x) for x in (state.get("seen") or [])]
    seen_set = set(seen)
    if client_factory is None:
        client = client_for(provider, cfg)
    elif isinstance(client_factory, dict):
        factory = client_factory.get(provider)
        client = factory(cfg) if callable(factory) else client_for(provider, cfg)
    elif hasattr(client_factory, "list_ids"):
        client = client_factory
    else:
        client = client_factory(cfg)
    ids = [str(i) for i in client.list_ids(scope, limit=20)]
    new_ids = [i for i in ids if i not in seen_set]
    checked = 0
    alerts = 0
    limited = False
    for n, mid in enumerate(new_ids):
        raw = client.fetch_raw(mid)
        if not raw:
            seen.append(mid)
            seen_set.add(mid)
            continue
        try:
            team.consume_check(org["id"])
        except TeamError as exc:
            limited = True
            team.update_watch(watch["id"], "limit", str(exc), state={"seen": seen[-300:]})
            break
        report = _mail_result(hold, team, org, raw, "%s-%d" % (provider, n), source=provider)
        checked += 1
        seen.append(mid)
        seen_set.add(mid)
        if report["verdict"] in ("HOLD", "CHECK"):
            alerts += 1
    if not limited:
        if checked:
            msg = "Checked %d new mail, %d alert%s." % (checked, alerts, "" if alerts == 1 else "s")
        else:
            msg = "No new mail."
        team.update_watch(watch["id"], "ok", msg, state={"seen": seen[-300:]})
    return {"checked": checked, "alerts": alerts, "limited": limited}


def _run_lookalike(team, org, watch, lookup=None) -> dict:
    from .radar import radar as radar_scan

    cfg = watch.get("config_data") or {}
    domain = (cfg.get("domain") or "").strip().lower()
    if not domain:
        raise TeamError("The lookalike watch has no domain.")
    try:
        state = json.loads(watch.get("state") or "{}")
    except Exception:
        state = {}
    seen = list(state.get("seen") or [])
    res = radar_scan(domain, lookup=lookup)
    new = []
    for item in res.get("found") or []:
        v = item.get("domain", "")
        if v and v not in seen:
            seen.append(v)
            new.append(item)
    hits = 0
    for item in new:
        made = team.seccase_open_or_update(
            org["id"], "Lookalike domain registered: %s" % item["domain"], "high", "network",
            {"domains": [item["domain"]]},
            "A domain close to %s is registered. Created %s. Check it before you act." % (domain, item.get("created") or "date unknown"),
            {"registrar": item.get("registrar", ""), "age_days": item.get("age_days")}, "watch", "look:" + item["domain"], 1)
        if made.get("created"):
            hits += 1
            team.add_alert(org["id"], "", "lookalike", "high", ("Lookalike domain: " + item["domain"])[:300],
                           "Registered close to %s. Case %s." % (domain, made["ref"]))
    msg = "Checked %d lookalike domains, %d new." % (res.get("checked", 0), len(new))
    team.update_watch(watch["id"], "ok", msg, state={"seen": seen[-300:]})
    return {"checked": res.get("checked", 0), "new": len(new)}


def run_watch(hold, team, org, watch: dict, online: bool = True, imap_factory=None, lookup=None,
              cloud_factory=None, client_factory=None) -> dict:
    kind = watch.get("kind")
    if kind == "mailbox":
        return _run_mailbox(hold, team, org, watch, imap_factory=imap_factory)
    if kind in ("microsoft", "workspace"):
        return _run_cloud(hold, team, org, watch, kind, client_factory=cloud_factory)
    if kind == "domain":
        if lookup is None and not online:
            raise TeamError("Network checks are off, so the domain watch cannot run.")
        return _run_domain(team, org, watch, lookup=lookup)
    if kind in ("entra_signin", "workspace_audit"):
        from .identity import run_identity
        provider = "microsoft" if kind == "entra_signin" else "workspace"
        factory = cloud_factory
        if factory is None and hasattr(client_factory, "signin_logs"):
            factory = client_factory
        return run_identity(team, org, watch, provider, client_factory=factory)
    if kind == "lookalike":
        return _run_lookalike(team, org, watch, lookup=lookup)
    raise TeamError("Unknown watch type: %s" % kind)

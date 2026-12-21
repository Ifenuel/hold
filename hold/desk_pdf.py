"""Reader-friendly PDF reports for workspace backups and the audit log."""
from __future__ import annotations

from io import BytesIO

from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .brand import (AMBER, AMBER_DARK, INK, LINE, LINE_SOFT, MUTED, PANEL, PANEL_WARM, canvas_maker,
                    clean_table, draw_header, esc, panel, section_head, styles)

CONTENT_WIDTH = A4[0] - 36 * mm

ACTION_LABELS = {
    "org.created": "Workspace created", "auth.login": "Signed in", "auth.logout": "Signed out",
    "member.added": "Team member added", "member.removed": "Team member removed",
    "api_key.created": "API key created", "api_key.revoked": "API key revoked",
    "supplier.created": "Supplier saved", "supplier.removed": "Supplier removed",
    "supplier.call_logged": "Supplier call logged", "watch.created": "Watch added",
    "watch.removed": "Watch removed", "watch.run": "Watch run", "watch.mail_check": "Mail checked with Hold",
    "alerts.read": "Alert marked read", "alerts.read_all": "All alerts marked read",
    "alerts.archived": "Alert archived", "alerts.deleted": "Alert deleted", "alerts.restore": "Alert restored",
    "settings.updated": "Alert settings changed", "settings.test_alert": "Test alert sent",
    "sender.trusted": "Sender marked legitimate", "sender.untrusted": "Trusted sender removed",
    "case.feedback": "Case feedback saved", "evidence.exported": "Case file exported",
    "case.opened": "Case opened", "case.updated": "Case updated", "case.note": "Note added to case",
    "case.action_requested": "Response action requested", "case.action_approved": "Response action approved",
    "case.action_rejected": "Response action rejected", "case.action_result": "Response action result",
    "case.false_positive": "Case closed as false alarm", "cases.exported": "Case list exported",
    "leaks.scanned": "Leak Watch scan run", "leak.confirmed": "Leak hit confirmed", "leak.dismissed": "Leak hit dismissed",
    "desk.settings": "Desk settings changed", "desk.digest": "Daily digest sent",
    "backup.created": "Backup created", "backup.restored": "Backup restored", "backup.downloaded": "Backup report downloaded",
    "audit.exported": "Audit log exported", "desk.setup": "Desk setup",
}

META_LABELS = {
    "alerts": "New alerts", "rows": "Rows", "kind": "Type", "format": "File format",
    "status": "Status", "result": "Result", "action": "Action", "target": "Target",
    "reason": "Reason", "note": "Note", "delivery": "Delivery", "dry_run": "Dry run",
    "on_call_email": "On-call email", "escalation_minutes": "Escalation delay (minutes)",
    "digest_hour": "Digest hour (UTC)", "source": "Source", "channel": "Channel",
    "signin": "Sign-in watch", "label": "Label", "title": "Title", "severity": "Severity",
    "terms": "Search terms", "hits": "Hits found", "new": "New hits", "errors": "Errors",
    "created": "New entries", "completed": "Completed", "creator": "Created by",
    "email": "Email", "bank_saved": "Bank details saved", "has_case": "Linked to a case",
    "outcome": "Call outcome", "model_ready": "Learning model ready", "examples": "Examples used",
    "view": "Alert view", "alert_id": "Alert number",
    "size": "Size (bytes)", "uri": "Page", "chars": "Characters", "changed": "Rows changed",
    "unread_count": "Unread alerts", "superseded": "Old backups replaced",
}

WATCH_KINDS = {
    "mailbox": "Mailbox over IMAP", "microsoft": "Microsoft 365 mailbox",
    "workspace": "Google Workspace mailbox", "domain": "Domain watch",
    "entra_signin": "Microsoft sign-in watch", "workspace_audit": "Google Workspace sign-in watch",
    "lookalike": "Lookalike domain watch",
}

ACTION_CODES = {
    "quarantine_mail": "Move mail to spam", "block_sender": "Block sender", "disable_account": "Disable account",
    "revoke_sessions": "Sign out all sessions", "isolate_host": "Isolate server", "block_ip": "Block IP address",
    "kill_process": "Stop process", "disable_user": "Disable user",
}

CALL_OUTCOMES = {
    "confirmed": "They confirmed the bank change",
    "no_change": "They sent no request. Treat the email as fraud",
    "not_reached": "Could not reach them. Do not pay yet",
    "unsure": "Not sure. Escalate to the owner",
}


def _clean_watch_message(msg: str) -> str:
    text = (msg or "").strip()
    low = text.lower()
    if "authenticationfailed" in low or "authentication failed" in low or "invalid credentials" in low:
        return "Mail server refused the sign-in. Check the username and app password."
    if text.startswith("error: b'") or text.startswith("error: b\""):
        text = text[8:].strip("'\"")
    if "no new mail" in low:
        return "No new mail."
    return text[:180] or "-"


def _who(e: dict) -> str:
    name = (e.get("actor_name") or "").strip()
    email = (e.get("actor_email") or "").strip()
    role = (e.get("actor_role") or "").strip()
    if name and email:
        out = "%s <%s>" % (name, email)
    else:
        out = name or email or "Unknown"
    if role:
        out += " (%s)" % role
    return out


def _human(v) -> str:
    if isinstance(v, bool):
        return "Yes" if v else "No"
    if isinstance(v, (list, tuple)):
        return ", ".join(str(x) for x in v[:8])
    if isinstance(v, dict):
        return ", ".join("%s: %s" % (k, v[k]) for k in list(v)[:6])
    return str(v)


def describe_meta(meta: dict | None) -> list[str]:
    """Turn raw audit details into short readable phrases for the page and the PDF."""
    skip = {"supplier_id", "member_id", "watch_id", "key_id", "prefix", "case_id", "backup_id", "org_id", "actor_id",
            "alert_id", "action_id"}
    out: list[str] = []
    for k, v in (meta or {}).items():
        if k in skip or v in ("", None, [], {}):
            continue
        label = META_LABELS.get(k, k.replace("_", " ").capitalize())
        if k == "action" and isinstance(v, str):
            v = ACTION_CODES.get(v, v.replace("_", " ").capitalize())
        elif k == "kind" and isinstance(v, str):
            v = WATCH_KINDS.get(v, v.replace("_", " ").capitalize())
        elif k == "format" and isinstance(v, str):
            v = v.upper()
        elif k == "size" and isinstance(v, (int, float)):
            v = "%.1f KB" % (v / 1024.0)
        elif k == "outcome" and isinstance(v, str):
            v = CALL_OUTCOMES.get(v, v)
        if k == "size":
            label = "Stored size"
        out.append("%s: %s" % (label, _human(v)))
    return out


def _doc(buf, title: str, subject: str) -> SimpleDocTemplate:
    return SimpleDocTemplate(
        buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=46 * mm, bottomMargin=24 * mm,
        title=title, author="Hold", subject=subject, creator="Hold",
    )


def _note(text: str, warm: bool = False):
    s = styles()
    return panel([Paragraph(esc(text), s["small"])], background=PANEL_WARM if warm else PANEL,
                 accent=AMBER if warm else None, padding=9)


def _kv_rows(pairs: list[tuple[str, str]]):
    s = styles()
    return [[Paragraph(esc(k).upper(), s["kv_label"]), Paragraph(esc(v or "-"), s["td_small"])] for k, v in pairs]


def _kv_table(pairs: list[tuple[str, str]]):
    s = styles()
    t = Table(_kv_rows(pairs), colWidths=[52 * mm, CONTENT_WIDTH - 52 * mm])
    t.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE_SOFT),
        ("BOX", (0, 0), (-1, -1), 0.5, LINE),
    ]))
    return t


def _empty(text: str) -> Paragraph:
    return Paragraph(esc(text), styles()["small"])


def build_backup_pdf(data: dict, meta: dict | None = None) -> bytes:
    """Readable backup report. It never includes password hashes, salts or encrypted config values."""
    s = styles()
    meta = meta or {}
    org = data.get("org") or {}
    members = data.get("members") or []
    keys = data.get("api_keys") or []
    watches = data.get("watches") or []
    suppliers = data.get("suppliers") or []
    calls = data.get("calls") or []
    trusted = data.get("trusted_senders") or []
    sup_name = {sp.get("id"): sp.get("name") or "Supplier" for sp in suppliers}
    bid = str(meta.get("id") or "")
    ref = ("BACKUP #%s" % bid) if bid else "BACKUP"
    buf = BytesIO()
    doc = _doc(buf, "Hold workspace backup report", "Backup report for %s" % (org.get("name") or "workspace"))
    story = [_note("This is the readable backup report for your workspace. Hold keeps the encrypted restore file on its server. "
                   "This report shows what is inside that backup. It never shows passwords, password hashes or secret keys.", warm=True),
             Spacer(1, 11)]
    story += section_head("01", "Backup summary")
    story.append(_kv_table([
        ("Workspace", "%s (%s)" % (org.get("name") or "Workspace", org.get("id") or "-")),
        ("Backup label", meta.get("label") or "Backup"),
        ("Backup type", "Automatic safety snapshot" if int(meta.get("auto") or 0) else "Manual backup"),
        ("Created by", meta.get("created_by") or "system"),
        ("Created (UTC)", (meta.get("created_at") or data.get("created_at") or "")[:16].replace("T", " ")),
        ("Stored size", "%.1f KB" % ((int(meta.get("size") or 0)) / 1024.0)),
        ("Restore access", "Workspace owner only"),
    ]))
    story.append(Spacer(1, 11))

    story += section_head("02", "Workspace settings")
    story.append(_kv_table([
        ("Workspace email", org.get("email") or "Not set"),
        ("Alert email", org.get("alert_email") or "Not set"),
        ("Plan", (org.get("plan") or "free").capitalize()),
        ("Alert webhook", "Set" if org.get("webhook_url") else "Not set"),
        ("Workspace created (UTC)", (org.get("created_at") or "")[:16].replace("T", " ")),
    ]))
    story.append(Spacer(1, 11))

    story += section_head("03", "Team members (%d)" % len(members))
    if members:
        rows = [[Paragraph(h, s["th"]) for h in ("NAME", "EMAIL", "ROLE", "ADDED (UTC)")]]
        for m in members:
            rows.append([Paragraph(esc(m.get("name") or "-"), s["td_bold"]), Paragraph(esc(m.get("email") or "-"), s["td_small"]),
                         Paragraph(esc((m.get("role") or "").capitalize() or "-"), s["td_small"]),
                         Paragraph(esc((m.get("created_at") or "")[:16].replace("T", " ")), s["td_small"])])
        story.append(clean_table(rows, [36 * mm, 68 * mm, 26 * mm, CONTENT_WIDTH - 130 * mm]))
    else:
        story.append(_empty("No team members in this backup."))
    story.append(Spacer(1, 11))

    story += section_head("04", "API keys (%d)" % len(keys))
    if keys:
        rows = [[Paragraph(h, s["th"]) for h in ("NAME", "KEY START", "STATUS", "CREATED (UTC)", "LAST USED (UTC)")]]
        for k in keys:
            rows.append([Paragraph(esc(k.get("name") or "Key"), s["td_bold"]),
                         Paragraph(esc((k.get("prefix") or "") + " ...."), s["mono_small"]),
                         Paragraph("Active" if int(k.get("active") or 0) else "Revoked", s["td_small"]),
                         Paragraph(esc((k.get("created_at") or "")[:16].replace("T", " ")), s["td_small"]),
                         Paragraph(esc((k.get("last_used") or "")[:16].replace("T", " ") or "Never"), s["td_small"])])
        story.append(clean_table(rows, [38 * mm, 34 * mm, 20 * mm, 41 * mm, CONTENT_WIDTH - 133 * mm]))
        story.append(Spacer(1, 4))
        story.append(Paragraph(esc("Only the start of each key is shown. The full key is not stored and cannot be recovered."), s["small"]))
    else:
        story.append(_empty("No API keys in this backup."))
    story.append(Spacer(1, 11))

    story += section_head("05", "Suppliers (%d)" % len(suppliers))
    if suppliers:
        rows = [[Paragraph(h, s["th"]) for h in ("SUPPLIER", "DOMAIN AND EMAIL", "BANK ACCOUNT ON FILE", "PHONE")]]
        for sp in suppliers:
            contact = "\n".join(x for x in (sp.get("domain"), sp.get("email")) if x) or "-"
            bank = " ".join(x for x in (sp.get("bank"), sp.get("account")) if x) or "Not saved"
            rows.append([Paragraph(esc(sp.get("name") or "Supplier"), s["td_bold"]),
                         Paragraph(esc(contact).replace("\n", "<br/>"), s["td_small"]),
                         Paragraph(esc(bank), s["td_small"]), Paragraph(esc(sp.get("phone") or "-"), s["td_small"])])
        story.append(clean_table(rows, [42 * mm, 52 * mm, 48 * mm, CONTENT_WIDTH - 142 * mm]))
    else:
        story.append(_empty("No suppliers saved in this backup."))
    story.append(Spacer(1, 11))

    story += section_head("06", "Supplier calls logged (%d)" % len(calls))
    if calls:
        rows = [[Paragraph(h, s["th"]) for h in ("DATE (UTC)", "SUPPLIER", "OUTCOME", "NOTES")]]
        for c in calls:
            outcome = CALL_OUTCOMES.get(c.get("outcome") or "", c.get("outcome") or "-")
            rows.append([Paragraph(esc((c.get("created_at") or "")[:16].replace("T", " ")), s["td_small"]),
                         Paragraph(esc(sup_name.get(c.get("supplier_id"), "Supplier")), s["td_small"]),
                         Paragraph(esc(outcome), s["td_small"]), Paragraph(esc(c.get("notes") or "-"), s["td_small"])])
        story.append(clean_table(rows, [26 * mm, 34 * mm, 52 * mm, CONTENT_WIDTH - 112 * mm]))
    else:
        story.append(_empty("No supplier calls logged in this backup."))
    story.append(Spacer(1, 11))

    story += section_head("07", "Watches (%d)" % len(watches))
    if watches:
        rows = [[Paragraph(h, s["th"]) for h in ("LABEL", "TYPE", "STATUS", "LAST CHECK (UTC)", "LAST RESULT")]]
        for w in watches:
            status = "Active" if int(w.get("active") or 0) else "Paused"
            last = (w.get("last_run") or "")[:16].replace("T", " ") or "Never"
            state = (w.get("last_status") or "").strip()
            if state == "ok":
                status = "Active, last run ok"
            elif state:
                status = "Active, last run had a problem" if int(w.get("active") or 0) else "Paused"
            rows.append([Paragraph(esc(w.get("label") or "Watch"), s["td_bold"]),
                         Paragraph(esc(WATCH_KINDS.get(w.get("kind") or "", w.get("kind") or "Watch")), s["td_small"]),
                         Paragraph(esc(status), s["td_small"]), Paragraph(esc(last), s["td_small"]),
                         Paragraph(esc(_clean_watch_message(w.get("last_message") or "")), s["td_small"])])
        story.append(clean_table(rows, [40 * mm, 30 * mm, 29 * mm, 22 * mm, CONTENT_WIDTH - 121 * mm]))
    else:
        story.append(_empty("No watches in this backup."))
    story.append(Spacer(1, 11))

    story += section_head("08", "Trusted senders (%d)" % len(trusted))
    if trusted:
        rows = [[Paragraph(h, s["th"]) for h in ("TRUSTED EMAIL OR DOMAIN", "ADDED BY", "ADDED (UTC)")]]
        for t in trusted:
            who = t.get("email") or t.get("domain") or "-"
            rows.append([Paragraph(esc(who), s["td_bold"]), Paragraph(esc(t.get("created_by") or "-"), s["td_small"]),
                         Paragraph(esc((t.get("created_at") or "")[:16].replace("T", " ")), s["td_small"])])
        story.append(clean_table(rows, [74 * mm, 60 * mm, CONTENT_WIDTH - 134 * mm]))
    else:
        story.append(_empty("No trusted senders in this backup."))
    story.append(Spacer(1, 11))

    story += section_head("09", "What a restore changes")
    story.append(_kv_table([
        ("Restored from this backup", "Workspace settings, team members, API keys, suppliers, supplier calls, watches and trusted senders."),
        ("Not changed by a restore", "Audit log, alerts and case records stay in the database."),
        ("Before a restore", "Hold saves a safety copy of the current workspace first."),
        ("Who can restore", "Only the workspace owner. Open Audit & backup and press Restore on this backup."),
    ]))

    ref_short = ("BACKUP #%s" % bid) if bid else ""
    def _header(canv, d):
        draw_header(canv, d, "Backup report", ref_short, subtitle="WORKSPACE BACKUP REPORT")

    doc.build(story, onFirstPage=_header, onLaterPages=_header,
              canvasmaker=canvas_maker(ref_short, "Workspace backup"))
    return buf.getvalue()


def build_audit_pdf(events: list[dict], org: dict, exported_by: str = "", filter_text: str = "",
                    generated_at: str = "") -> bytes:
    """Readable audit log report. Newest events first."""
    s = styles()
    total = len(events)
    shown = events[:2000]
    buf = BytesIO()
    doc = _doc(buf, "Hold audit log report", "Audit log for %s" % (org.get("name") or "workspace"))
    story = [_note("This report lists every important action in the workspace, newest first. Use it to see who did what, and when. "
                   "Passwords and secret keys are never written to the audit log.", warm=True), Spacer(1, 11)]
    story += section_head("01", "Report summary")
    story.append(_kv_table([
        ("Workspace", "%s (%s)" % (org.get("name") or "Workspace", org.get("id") or "-")),
        ("Filter", filter_text or "All actions"),
        ("Events in this report", "%d%s" % (total, (" (showing the newest 2,000)" if total > len(shown) else ""))),
        ("Exported by", exported_by or "-"),
        ("Generated (UTC)", generated_at or "-"),
        ("Full data export", "Use Export CSV on the Audit & backup page for a spreadsheet copy of all events."),
    ]))
    story.append(Spacer(1, 11))
    story += section_head("02", "Events")
    if shown:
        rows = [[Paragraph(h, s["th"]) for h in ("DATE (UTC)", "WHO", "ACTION", "DETAILS", "IP")]]
        for e in shown:
            label = ACTION_LABELS.get(e.get("action", ""), (e.get("action") or "").replace(".", " ").capitalize())
            bits = []
            if e.get("target"):
                bits.append(str(e.get("target")))
            bits.extend(describe_meta(e.get("meta_data") or {}))
            rows.append([
                Paragraph(esc((e.get("created_at") or "")[:16].replace("T", " ")), s["td_small"]),
                Paragraph(esc(_who(e)), s["td_small"]),
                Paragraph(esc(label), s["td_bold"]),
                Paragraph(esc(" | ".join(bits) or "-"), s["td_small"]),
                Paragraph(esc(e.get("ip") or "-"), s["td_small"]),
            ])
        story.append(clean_table(rows, [22 * mm, 38 * mm, 30 * mm, CONTENT_WIDTH - 110 * mm, 20 * mm]))
    else:
        story.append(_empty("No events match this filter."))

    def _header(canv, d):
        draw_header(canv, d, "Audit log", "AUDIT REPORT", subtitle="WORKSPACE AUDIT LOG")

    doc.build(story, onFirstPage=_header, onLaterPages=_header,
              canvasmaker=canvas_maker("audit", "Audit log"))
    return buf.getvalue()

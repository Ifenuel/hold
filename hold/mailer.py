"""Send Hold email through Brevo.

Set HOLD_BREVO_API_KEY to a Brevo API v3 key. Set HOLD_MAIL_FROM to a
verified Brevo sender. If the key is missing, Hold keeps working and
records that email was skipped.
"""
from __future__ import annotations

import html
import os
from typing import Any

import httpx

BREVO_URL = "https://api.brevo.com/v3/smtp/email"
DEFAULT_FROM = "odunayoawoyo@gmail.com"
DEFAULT_FROM_NAME = "Hold"
DEFAULT_BASE_URL = "https://hold-woad.vercel.app"


class MailError(RuntimeError):
    """Brevo refused the message or the network failed."""


def enabled() -> bool:
    return bool(os.environ.get("HOLD_BREVO_API_KEY", "").strip())


def _from() -> tuple[str, str]:
    return (
        os.environ.get("HOLD_MAIL_FROM", DEFAULT_FROM).strip() or DEFAULT_FROM,
        os.environ.get("HOLD_MAIL_FROM_NAME", DEFAULT_FROM_NAME).strip() or DEFAULT_FROM_NAME,
    )


def base_url() -> str:
    return (os.environ.get("HOLD_BASE_URL", DEFAULT_BASE_URL).strip() or DEFAULT_BASE_URL).rstrip("/")


def send_email(to: str, subject: str, html_body: str, text_body: str = "", tags: list[str] | None = None) -> dict[str, Any]:
    """Send one email. Return a small result; raise MailError on failure."""
    to = (to or "").strip()
    if not to or "@" not in to:
        raise MailError("No valid recipient email.")
    key = os.environ.get("HOLD_BREVO_API_KEY", "").strip()
    if not key:
        return {"sent": False, "skipped": "HOLD_BREVO_API_KEY is not set"}
    sender_email, sender_name = _from()
    payload: dict[str, Any] = {
        "sender": {"email": sender_email, "name": sender_name},
        "to": [{"email": to}],
        "subject": subject[:250],
        "htmlContent": html_body,
    }
    if text_body:
        payload["textContent"] = text_body
    if tags:
        payload["tags"] = [t[:40] for t in tags[:5]]
    try:
        r = httpx.post(BREVO_URL, json=payload, headers={"api-key": key, "accept": "application/json"}, timeout=10)
    except Exception as exc:
        raise MailError("Brevo network error: %s" % str(exc)[:180]) from exc
    if r.status_code >= 300:
        raise MailError("Brevo refused the email (%s): %s" % (r.status_code, r.text[:180]))
    data = r.json() if r.content else {}
    return {"sent": True, "message_id": data.get("messageId", ""), "to": to}


def _wrap(title: str, body_html: str) -> str:
    return (
        "<div style=\"font-family:Arial,Helvetica,sans-serif;color:#0B0F14;line-height:1.5;max-width:560px\">"
        "<p style=\"font-size:12px;letter-spacing:.12em;color:#B42318;font-weight:700;margin:0 0 8px\">HOLD</p>"
        "<h1 style=\"font-size:22px;line-height:1.25;margin:0 0 14px\">%s</h1>%s"
        "<p style=\"font-size:12px;color:#667085;margin-top:24px\">Hold checks email for fraud and keeps evidence for the bank.</p>"
        "</div>" % (html.escape(title), body_html)
    )


def send_welcome_email(org: dict, user: dict) -> dict[str, Any]:
    name = html.escape((user.get("name") or user.get("email") or "there").split("@")[0])
    org_name = html.escape(org.get("name") or "your workspace")
    link = base_url() + "/team"
    body = (
        "<p>Hello %s,</p>"
        "<p>Your Hold workspace <strong>%s</strong> is ready.</p>"
        "<p>Next: open the workspace, add a supplier, then check an email. Hold will show a clear verdict and keep the evidence.</p>"
        "<p><a href=\"%s\" style=\"display:inline-block;background:#0B0F14;color:#fff;padding:10px 16px;border-radius:8px;text-decoration:none\">Open your workspace</a></p>"
        "<p>Free plan: 25 checks a month, 2 members, 3 suppliers, 1 watch and 1 API key.</p>"
        % (name, org_name, link)
    )
    text = "Hello %s,\n\nYour Hold workspace %s is ready.\n\nOpen it: %s\n\nFree plan: 25 checks a month, 2 members, 3 suppliers, 1 watch and 1 API key.\n" % (
        (user.get("name") or user.get("email") or "there").split("@")[0], org.get("name") or "your workspace", link)
    return send_email(user.get("email", ""), "Your Hold workspace is ready", _wrap("Your workspace is ready", body), text, ["hold-welcome"])


def send_signup_notice(org: dict, user: dict) -> dict[str, Any]:
    owner = os.environ.get("HOLD_SIGNUP_NOTICE_EMAIL", "awoyoemmanuel12@gmail.com").strip()
    if not owner:
        return {"sent": False, "skipped": "no notice address"}
    body = (
        "<p>A new workspace was created.</p>"
        "<p><strong>%s</strong><br>%s<br>%s</p>"
        "<p>Workspace id: <span style=\"font-family:monospace\">%s</span></p>"
        % (html.escape(org.get("name") or ""), html.escape(user.get("name") or ""), html.escape(user.get("email") or ""), html.escape(org.get("id") or ""))
    )
    text = "New Hold workspace: %s\n%s <%s>\nWorkspace id: %s\n" % (
        org.get("name") or "", user.get("name") or "", user.get("email") or "", org.get("id") or "")
    return send_email(owner, "New Hold workspace: %s" % (org.get("name") or "unnamed"), _wrap("New workspace", body), text, ["hold-signup"])


def send_alert_email(org: dict, title: str, body: str, case_id: str = "") -> dict[str, Any]:
    to = (org.get("alert_email") or "").strip()
    if not to:
        return {"sent": False, "skipped": "no alert email on record"}
    link = base_url() + ("/case/%s" % case_id if case_id else "/team/alerts")
    safe_body = "<p>%s</p>" % html.escape(body or "").replace("\n", "<br>")
    html_body = _wrap(title, safe_body + "<p><a href=\"%s\">Open in Hold</a></p>" % link)
    text = "%s\n\n%s\n\nOpen: %s\n" % (title, body or "", link)
    return send_email(to, "[Hold] %s" % title[:180], html_body, text, ["hold-alert"])

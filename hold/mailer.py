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

from .team import PLANS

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


def _email_shell(preheader: str, inner_html: str, title: str = "Hold") -> str:
    """One clean Hold email frame. Tables and inline styles for mail apps."""
    home = base_url() + "/"
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        "<meta name=\"color-scheme\" content=\"light\">"
        "<title>%s</title>"
        "<style>"
        "@media (max-width:600px){.em-pad{padding:24px 20px !important}.em-h1{font-size:27px !important}"
        ".em-head{padding:0 4px 14px 4px !important}.em-foot{padding:16px 4px 0 4px !important}}"
        "</style></head>"
        "<body style=\"margin:0;padding:0;background:#F4F6FB;-webkit-text-size-adjust:100%%;\">"
        "<div style=\"display:none;max-height:0;overflow:hidden;opacity:0;color:#F4F6FB;\">%s</div>"
        "<table role=\"presentation\" width=\"100%%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" "
        "style=\"background:#F4F6FB;margin:0;padding:0;\">"
        "<tr><td align=\"center\" style=\"padding:28px 12px;\">"
        "<table role=\"presentation\" width=\"100%%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" "
        "style=\"max-width:600px;width:100%%;margin:0 auto;\">"
        "<tr><td class=\"em-head\" style=\"padding:0 6px 16px 6px;\">"
        "<table role=\"presentation\" width=\"100%%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\"><tr>"
        "<td align=\"left\" style=\"vertical-align:middle;\">"
        "<table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\"><tr>"
        "<td width=\"34\" height=\"34\" align=\"center\" valign=\"middle\" "
        "style=\"background:#1B2DFF;border-radius:9px;color:#FFFFFF;font-family:Arial,Helvetica,sans-serif;"
        "font-size:18px;font-weight:700;line-height:34px;\">H</td>"
        "<td style=\"padding-left:10px;font-family:Arial,Helvetica,sans-serif;font-size:21px;font-weight:700;"
        "letter-spacing:-0.4px;color:#0D1626;\">Hold</td>"
        "</tr></table></td>"
        "<td align=\"right\" style=\"font-family:'Courier New',Courier,monospace;font-size:10px;"
        "letter-spacing:1.2px;text-transform:uppercase;color:#6B7890;\">Email fraud checks</td>"
        "</tr></table></td></tr>"
        "<tr><td class=\"em-pad\" style=\"background:#FFFFFF;border:1px solid #E2E8F2;border-radius:16px;"
        "padding:36px 34px;\">%s</td></tr>"
        "<tr><td class=\"em-foot\" style=\"padding:18px 8px 0 8px;font-family:Arial,Helvetica,sans-serif;"
        "font-size:12px;line-height:1.65;color:#6B7890;\">"
        "You received this email because you created a Hold workspace.<br>"
        "Hold checks email for fraud and keeps evidence for the bank.<br>"
        "<a href=\"%s\" style=\"color:#1B2DFF;text-decoration:none;\">%s</a>"
        "</td></tr>"
        "</table></td></tr></table></body></html>"
        % (html.escape(title), html.escape(preheader), inner_html, html.escape(home), html.escape(base_url().replace("https://", "")))
    )


def _wrap(title: str, body_html: str) -> str:
    inner = (
        "<h1 class=\"em-h1\" style=\"margin:0 0 16px 0;font-family:Arial,Helvetica,sans-serif;font-size:30px;"
        "line-height:1.15;letter-spacing:-0.8px;font-weight:700;color:#0D1626;\">%s</h1>"
        "<div style=\"font-family:Arial,Helvetica,sans-serif;font-size:16px;line-height:1.65;color:#263349;\">%s</div>"
        % (html.escape(title), body_html)
    )
    return _email_shell(title, inner, title)


def send_welcome_email(org: dict, user: dict) -> dict[str, Any]:
    raw_name = (user.get("name") or user.get("email") or "there").split("@")[0]
    name = html.escape(raw_name)
    org_name = html.escape(org.get("name") or "your workspace")
    org_id = html.escape(org.get("id") or "")
    link = base_url() + "/team"
    plan = PLANS.get("free", {"checks": 25, "members": 2, "suppliers": 3, "watches": 1, "api_keys": 1})
    plan_line = "%d checks a day &middot; %d team members &middot; %d suppliers &middot; %d watch &middot; %d API key" % (
        plan["checks"], plan["members"], plan["suppliers"], plan["watches"], plan["api_keys"])
    plan_text = "%d checks a day, %d team members, %d suppliers, %d watch, %d API key" % (
        plan["checks"], plan["members"], plan["suppliers"], plan["watches"], plan["api_keys"])

    h1 = ("margin:0 0 14px 0;font-family:Arial,Helvetica,sans-serif;font-size:32px;line-height:1.12;"
          "letter-spacing:-1px;font-weight:700;color:#0D1626;")
    p = "margin:0 0 16px 0;font-family:Arial,Helvetica,sans-serif;font-size:16px;line-height:1.65;color:#263349;"
    label = ("margin:0 0 6px 0;font-family:'Courier New',Courier,monospace;font-size:10px;letter-spacing:1.2px;"
             "text-transform:uppercase;color:#6B7890;")
    step_no = ("width:34px;padding:0 12px 16px 0;vertical-align:top;font-family:'Courier New',Courier,monospace;"
               "font-size:12px;font-weight:700;color:#1B2DFF;")
    step_title = "margin:0 0 2px 0;font-family:Arial,Helvetica,sans-serif;font-size:15px;font-weight:700;color:#0D1626;"
    step_text = "margin:0;font-family:Arial,Helvetica,sans-serif;font-size:14px;line-height:1.55;color:#4A5870;"

    inner = (
        "<p style=\"%s\">WELCOME TO HOLD</p>"
        "<h1 class=\"em-h1\" style=\"%s\">Your workspace is ready.</h1>"
        "<p style=\"%s\">Hello %s, your Hold workspace is open. Use it to check an email, save your suppliers and keep evidence for the bank.</p>"
        "<table role=\"presentation\" width=\"100%%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" "
        "style=\"margin:22px 0 24px 0;background:#F4F6FB;border:1px solid #E2E8F2;border-radius:12px;\"><tr>"
        "<td style=\"padding:16px 18px;\">"
        "<p style=\"%s\">Workspace</p>"
        "<p style=\"margin:0;font-family:Arial,Helvetica,sans-serif;font-size:19px;line-height:1.3;font-weight:700;color:#0D1626;\">%s</p>"
        "%s"
        "</td></tr></table>"
        "<table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" style=\"margin:0 0 26px 0;\"><tr>"
        "<td align=\"center\" bgcolor=\"#1B2DFF\" style=\"border-radius:10px;\">"
        "<a href=\"%s\" style=\"display:inline-block;padding:15px 26px;font-family:Arial,Helvetica,sans-serif;"
        "font-size:15px;font-weight:700;color:#FFFFFF;text-decoration:none;border-radius:10px;\">Open your workspace &rarr;</a>"
        "</td></tr></table>"
        "<p style=\"margin:0 0 12px 0;font-family:Arial,Helvetica,sans-serif;font-size:12px;font-weight:700;"
        "letter-spacing:1px;text-transform:uppercase;color:#6B7890;\">Start with three steps</p>"
        "<table role=\"presentation\" width=\"100%%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\">"
        "<tr><td style=\"%s\">01</td><td style=\"padding:0 0 16px 0;\"><p style=\"%s\">Save a supplier</p>"
        "<p style=\"%s\">Add the supplier name, domain, phone number and bank account you already know.</p></td></tr>"
        "<tr><td style=\"%s\">02</td><td style=\"padding:0 0 16px 0;\"><p style=\"%s\">Check an email</p>"
        "<p style=\"%s\">Upload the original .eml file. Hold checks the sender, links, files and bank account.</p></td></tr>"
        "<tr><td style=\"%s\">03</td><td style=\"padding:0 0 4px 0;\"><p style=\"%s\">Add a watch</p>"
        "<p style=\"%s\">Hold looks for new lookalike domains and alerts you in the workspace.</p></td></tr>"
        "</table>"
        "<table role=\"presentation\" width=\"100%%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" "
        "style=\"margin:24px 0 20px 0;background:#F4F6FB;border:1px solid #E2E8F2;border-radius:12px;\"><tr>"
        "<td style=\"padding:16px 18px;\">"
        "<p style=\"%s\">Free workspace includes</p>"
        "<p style=\"margin:0 0 6px 0;font-family:Arial,Helvetica,sans-serif;font-size:15px;font-weight:700;color:#0D1626;\">%s</p>"
        "<p style=\"margin:0;font-family:Arial,Helvetica,sans-serif;font-size:13px;line-height:1.55;color:#4A5870;\">"
        "Need a higher limit? Reply to this email.</p>"
        "</td></tr></table>"
        "<p style=\"margin:0;font-family:Arial,Helvetica,sans-serif;font-size:12px;line-height:1.6;color:#6B7890;\">"
        "If the button does not open, paste this address in your browser:<br>"
        "<a href=\"%s\" style=\"color:#1B2DFF;word-break:break-all;\">%s</a></p>"
        % (label, h1, p, name, label, org_name,
           ("<p style=\"margin:4px 0 0 0;font-family:'Courier New',Courier,monospace;font-size:11px;color:#6B7890;\">ID %s</p>" % org_id) if org_id else "",
           link,
           step_no, step_title, step_text,
           step_no, step_title, step_text,
           step_no, step_title, step_text,
           label, plan_line, link, html.escape(link))
    )
    body = _email_shell("Your Hold workspace %s is ready. Open it and run your first check." % (org.get("name") or ""), inner,
                        "Your Hold workspace is ready")
    text = (
        "Hello %s,\n\nYour Hold workspace \"%s\" is ready.\n\n"
        "Open your workspace: %s\n\n"
        "Start with three steps:\n"
        "1. Save a supplier: name, domain, phone number and bank account.\n"
        "2. Check an email: upload the original .eml file. Hold checks the sender, links, files and bank account.\n"
        "3. Add a watch: Hold looks for new lookalike domains and alerts you.\n\n"
        "Free workspace includes: %s.\nNeed a higher limit? Reply to this email.\n\n"
        "Hold checks email for fraud and keeps evidence for the bank.\n%s\n"
        % (raw_name, org.get("name") or "your workspace", link, plan_text, link)
    )
    return send_email(user.get("email", ""), "Your Hold workspace is ready", body, text, ["hold-welcome"])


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

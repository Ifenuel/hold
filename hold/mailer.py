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
        "replyTo": {"email": sender_email, "name": sender_name},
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


# Brand tokens: deep navy, electric blue, lime accent.
NAVY = "#0B1424"
BLUE = "#1B2DFF"
LIME = "#D8FF3E"
INK = "#0D1626"
BODY = "#33445C"
MUTED = "#6B7890"
PAGE = "#EEF2F8"
CARD_LINE = "#DCE5F2"
SOFT = "#F5F8FE"
SANS = "Arial,Helvetica,sans-serif"
MONO = "'Courier New',Courier,monospace"

_EMAIL_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light only">
<meta name="supported-color-schemes" content="light">
<title>__TITLE__</title>
<style>
@media (max-width:600px){
  .em-wrap{padding:16px 10px 22px 10px !important}
  .em-hero{padding:26px 22px 24px 22px !important}
  .em-body{padding:24px 22px 26px 22px !important}
  .em-h1{font-size:26px !important;line-height:1.14 !important}
  .em-pad-head{padding:0 2px 14px 2px !important}
  .em-foot{padding:16px 2px 0 2px !important}
}
</style>
</head>
<body style="margin:0;padding:0;background:__PAGE__;-webkit-text-size-adjust:100%;">
<div style="display:none;max-height:0;overflow:hidden;opacity:0;color:__PAGE__;">__PREHEADER__</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:__PAGE__;margin:0;padding:0;">
<tr><td align="center" class="em-wrap" style="padding:30px 14px 36px 14px;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:600px;width:100%;margin:0 auto;">
<tr><td class="em-pad-head" style="padding:0 4px 16px 4px;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr>
<td align="left" style="vertical-align:middle;">
<table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr>
<td width="36" height="36" align="center" valign="middle" style="background:__BLUE__;border-radius:10px;color:#FFFFFF;font-family:__SANS__;font-size:19px;font-weight:800;line-height:36px;">H</td>
<td style="padding-left:11px;font-family:__SANS__;font-size:22px;font-weight:800;letter-spacing:-0.5px;color:__INK__;">Hold</td>
</tr></table></td>
<td align="right" style="font-family:__MONO__;font-size:10px;letter-spacing:1.3px;text-transform:uppercase;color:__MUTED__;">Email fraud checks</td>
</tr></table></td></tr>
<tr><td style="background:#FFFFFF;border:1px solid __CARD_LINE__;border-radius:18px;overflow:hidden;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr>
<td class="em-hero" style="background:__NAVY__;padding:32px 34px 30px 34px;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr>
<td width="46" valign="top" style="padding-right:12px;"><div style="width:34px;height:4px;background:__LIME__;border-radius:2px;"></div></td>
<td><p style="margin:0 0 12px 0;font-family:__MONO__;font-size:10px;letter-spacing:1.6px;text-transform:uppercase;color:#9FB0D0;">__EYEBROW__</p>__HERO__</td>
</tr></table></td></tr>
<tr><td class="em-body" style="padding:30px 34px 32px 34px;background:#FFFFFF;">__BODY__</td></tr>
</table></td></tr>
<tr><td class="em-foot" style="padding:18px 10px 0 10px;font-family:__SANS__;font-size:12px;line-height:1.7;color:__MUTED__;">
You received this email because a Hold workspace was created for this address.<br>
Hold checks email for fraud and keeps evidence for the bank.<br>
<a href="__HOME__" style="color:__BLUE__;text-decoration:none;">__HOST__</a>
</td></tr>
</table></td></tr></table></body></html>"""


def _email_shell(eyebrow: str, hero_html: str, inner_html: str, preheader: str, title: str = "Hold") -> str:
    """One clean Hold email frame. Tables and inline styles for mail apps."""
    home = html.escape(base_url() + "/")
    return (
        _EMAIL_TEMPLATE
        .replace("__TITLE__", html.escape(title))
        .replace("__PREHEADER__", html.escape(preheader))
        .replace("__PAGE__", PAGE)
        .replace("__BLUE__", BLUE)
        .replace("__SANS__", SANS)
        .replace("__MONO__", MONO)
        .replace("__INK__", INK)
        .replace("__MUTED__", MUTED)
        .replace("__CARD_LINE__", CARD_LINE)
        .replace("__NAVY__", NAVY)
        .replace("__LIME__", LIME)
        .replace("__EYEBROW__", html.escape(eyebrow))
        .replace("__HERO__", hero_html)
        .replace("__BODY__", inner_html)
        .replace("__HOME__", home)
        .replace("__HOST__", home.replace("https://", "").rstrip("/"))
    )


def _hero_headline(text: str, sub: str = "") -> str:
    out = (
        '<h1 class="em-h1" style="margin:0;font-family:%s;font-size:31px;line-height:1.14;letter-spacing:-1px;'
        'font-weight:800;color:#FFFFFF;">%s</h1>' % (SANS, html.escape(text))
    )
    if sub:
        out += (
            '<p style="margin:11px 0 0 0;font-family:%s;font-size:15px;line-height:1.55;color:#B6C4DB;">%s</p>'
            % (SANS, html.escape(sub))
        )
    return out


def _wrap(title: str, body_html: str, eyebrow: str = "Hold", preheader: str = "") -> str:
    inner = (
        '<div style="font-family:%s;font-size:16px;line-height:1.68;color:%s;">%s</div>'
        % (SANS, BODY, body_html)
    )
    return _email_shell(eyebrow, _hero_headline(title), inner, preheader or title)


def send_welcome_email(org: dict, user: dict) -> dict[str, Any]:
    raw_name = (user.get("name") or user.get("email") or "there").split("@")[0]
    name = html.escape(raw_name)
    org_name = html.escape(org.get("name") or "your workspace")
    org_id = html.escape(org.get("id") or "")
    from .team import PLANS

    link = base_url() + "/team"
    plan = PLANS.get("free", {"checks": 25, "members": 2, "suppliers": 3, "watches": 1, "api_keys": 1})
    plan_line = "%d checks a day &middot; %d team members &middot; %d suppliers &middot; %d watch &middot; %d API key" % (
        plan["checks"], plan["members"], plan["suppliers"], plan["watches"], plan["api_keys"])
    plan_text = "%d checks a day, %d team members, %d suppliers, %d watch, %d API key" % (
        plan["checks"], plan["members"], plan["suppliers"], plan["watches"], plan["api_keys"])

    label = ("margin:0 0 7px 0;font-family:%s;font-size:10px;letter-spacing:1.4px;"
             "text-transform:uppercase;color:%s;" % (MONO, MUTED))
    step_no = ("width:36px;padding:0 12px 18px 0;vertical-align:top;font-family:%s;font-size:12px;"
               "font-weight:700;color:%s;" % (MONO, BLUE))
    step_title = "margin:0 0 2px 0;font-family:%s;font-size:15.5px;font-weight:700;color:%s;" % (SANS, INK)
    step_text = "margin:0;font-family:%s;font-size:14px;line-height:1.55;color:%s;" % (SANS, "#4A5870")
    para = "margin:0 0 18px 0;font-family:%s;font-size:16px;line-height:1.68;color:%s;" % (SANS, BODY)

    body = (
        '<p style="%s">Hello %s, your Hold workspace is open. Use it to check an email, '
        'save your suppliers and keep evidence for the bank.</p>'
        '<table role="presentation" width="100%%" cellpadding="0" cellspacing="0" border="0" '
        'style="margin:0 0 24px 0;background:%s;border:1px solid %s;border-radius:12px;"><tr>'
        '<td style="padding:18px 20px;">'
        '<p style="%s">Workspace</p>'
        '<p style="margin:0;font-family:%s;font-size:20px;line-height:1.3;font-weight:800;color:%s;">%s</p>'
        '%s'
        '</td></tr></table>'
        '<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 28px 0;"><tr>'
        '<td align="center" bgcolor="%s" style="border-radius:10px;">'
        '<a href="%s" style="display:inline-block;padding:15px 28px;font-family:%s;'
        'font-size:15px;font-weight:700;color:#FFFFFF;text-decoration:none;border-radius:10px;'
        'letter-spacing:.2px;">Open your workspace &rarr;</a>'
        '</td></tr></table>'
        '<p style="margin:0 0 14px 0;font-family:%s;font-size:10px;letter-spacing:1.4px;'
        'text-transform:uppercase;color:%s;font-weight:700;">Start with three steps</p>'
        '<table role="presentation" width="100%%" cellpadding="0" cellspacing="0" border="0">'
        '<tr><td style="%s">01</td><td style="padding:0 0 16px 0;"><p style="%s">Save a supplier</p>'
        '<p style="%s">Add the supplier name, domain, phone number and bank account you already know.</p></td></tr>'
        '<tr><td style="%s">02</td><td style="padding:0 0 16px 0;"><p style="%s">Check an email</p>'
        '<p style="%s">Upload the original .eml file. Hold checks the sender, links, files and bank account.</p></td></tr>'
        '<tr><td style="%s">03</td><td style="padding:0 0 4px 0;"><p style="%s">Add a watch</p>'
        '<p style="%s">Hold looks for new lookalike domains and alerts you in the workspace.</p></td></tr>'
        '</table>'
        '<table role="presentation" width="100%%" cellpadding="0" cellspacing="0" border="0" '
        'style="margin:24px 0 22px 0;background:%s;border:1px solid %s;border-radius:12px;"><tr>'
        '<td style="padding:18px 20px;">'
        '<p style="%s">Free workspace includes</p>'
        '<p style="margin:0 0 6px 0;font-family:%s;font-size:15px;font-weight:700;color:%s;">%s</p>'
        '<p style="margin:0;font-family:%s;font-size:13px;line-height:1.55;color:#4A5870;">'
        'Need a higher limit? Reply to this email.</p>'
        '</td></tr></table>'
        '<p style="margin:0;font-family:%s;font-size:12px;line-height:1.65;color:%s;">'
        'If the button does not open, paste this address in your browser:<br>'
        '<a href="%s" style="color:%s;word-break:break-all;">%s</a></p>'
        % (para, name,
           SOFT, CARD_LINE,
           label, SANS, INK, org_name,
           ('<p style="margin:5px 0 0 0;font-family:%s;font-size:11px;color:%s;">ID %s</p>' % (MONO, MUTED, org_id)) if org_id else "",
           BLUE, link, SANS,
           MONO, MUTED,
           step_no, step_title, step_text,
           step_no, step_title, step_text,
           step_no, step_title, step_text,
           SOFT, CARD_LINE,
           label, SANS, INK, plan_line,
           SANS,
           SANS, MUTED, link, BLUE, html.escape(link))
    )
    hero = _hero_headline("Your workspace is ready.", "Hello %s. Your fraud desk is open." % raw_name)
    body_html = _email_shell("Welcome to Hold", hero, body,
                             preheader="Your Hold workspace %s is ready. Open it and run your first check." % (org.get("name") or ""),
                             title="Your Hold workspace is ready")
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
    return send_email(user.get("email", ""), "Your Hold workspace is ready", body_html, text, ["hold-welcome"])


def send_signup_notice(org: dict, user: dict) -> dict[str, Any]:
    owner = os.environ.get("HOLD_SIGNUP_NOTICE_EMAIL", "").strip()
    if not owner:
        return {"sent": False, "skipped": "no notice address"}
    label = ("margin:0 0 5px 0;font-family:%s;font-size:10px;letter-spacing:1.4px;"
             "text-transform:uppercase;color:%s;" % (MONO, MUTED))
    body = (
        '<p style="margin:0 0 18px 0;font-family:%s;font-size:16px;line-height:1.68;color:%s;">'
        'A new Hold workspace was created.</p>'
        '<table role="presentation" width="100%%" cellpadding="0" cellspacing="0" border="0" '
        'style="background:%s;border:1px solid %s;border-radius:12px;"><tr><td style="padding:18px 20px;">'
        '<p style="%s">Workspace</p>'
        '<p style="margin:0 0 14px 0;font-family:%s;font-size:19px;font-weight:700;color:%s;">%s</p>'
        '<p style="%s">Owner</p>'
        '<p style="margin:0 0 14px 0;font-family:%s;font-size:15px;color:%s;">%s<br>%s</p>'
        '<p style="%s">Workspace ID</p>'
        '<p style="margin:0;font-family:%s;font-size:13px;color:%s;">%s</p>'
        '</td></tr></table>'
        % (SANS, BODY, SOFT, CARD_LINE,
           label, SANS, INK, html.escape(org.get("name") or ""),
           label, SANS, BODY, html.escape(user.get("name") or ""), html.escape(user.get("email") or ""),
           label, MONO, BODY, html.escape(org.get("id") or ""))
    )
    text = "New Hold workspace: %s\n%s <%s>\nWorkspace id: %s\n" % (
        org.get("name") or "", user.get("name") or "", user.get("email") or "", org.get("id") or "")
    body_html = _email_shell("New workspace", _hero_headline("New workspace created"),
                             body, "New Hold workspace: %s" % (org.get("name") or "unnamed"))
    return send_email(owner, "New Hold workspace: %s" % (org.get("name") or "unnamed"), body_html, text, ["hold-signup"])


def send_alert_email(org: dict, title: str, body: str, case_id: str = "") -> dict[str, Any]:
    to = (org.get("alert_email") or "").strip()
    if not to:
        return {"sent": False, "skipped": "no alert email on record"}
    link = base_url() + ("/case/%s" % case_id if case_id else "/team/alerts")
    safe_body = "".join(
        '<p style="margin:0 0 16px 0;font-family:%s;font-size:16px;line-height:1.68;color:%s;">%s</p>'
        % (SANS, BODY, html.escape(line))
        for line in (body or "").split("\n") if line.strip()
    ) or ('<p style="margin:0;font-family:%s;font-size:16px;color:%s;">Open Hold for the full details.</p>' % (SANS, BODY))
    inner = (
        safe_body
        + '<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:24px 0 0 0;"><tr>'
        '<td align="center" bgcolor="%s" style="border-radius:10px;">'
        '<a href="%s" style="display:inline-block;padding:14px 26px;font-family:%s;font-size:15px;'
        'font-weight:700;color:#FFFFFF;text-decoration:none;border-radius:10px;">Open in Hold &rarr;</a>'
        '</td></tr></table>'
        % (BLUE, link, SANS)
    )
    body_html = _email_shell("Hold alert", _hero_headline(title), inner,
                             preheader=title, title=title)
    text = "%s\n\n%s\n\nOpen: %s\n" % (title, body or "", link)
    return send_email(to, "[Hold] %s" % title[:180], body_html, text, ["hold-alert"])

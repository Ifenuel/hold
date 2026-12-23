"""Small web app: upload an email, get a verdict, download the evidence pack."""
from __future__ import annotations

import csv
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import threading
import time
from urllib.parse import quote_plus

from .vault import Vault, VaultError, DEMOGRAPHIC, CLINICAL, VITALS
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, FileResponse, Response
from starlette.exceptions import HTTPException as StarletteHTTPException
from io import BytesIO
from .pdf import build_pdf
from .recall import build_recall_letter
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles

from . import config, mailer, domaincheck
from .domainpdf import build_domain_pdf
from .desk_pdf import ACTION_LABELS, build_audit_pdf, build_backup_pdf, describe_meta
from .service import Hold, DailyLimitError
from .mfa import required as mfa_required
from .offer import OFFERS, QUOTE, invoice_pdf, offer_by_id
from .paycheck import PayError, check_payment, release_payment, verify_payment
from .textguard import analyze_message
from .callsheet import OUTCOMES, build_call_sheet
from .team import (Team, TeamError, PLANS, ACTION_NAMES, ACTION_STATUS, ACTION_EFFECT, ACTION_PHRASES)
from .watches import browse_mailbox_page, check_mailbox_uid, friendly_imap_error

HERE = Path(__file__).resolve().parent
DEMO_DIR = HERE.parent / "demo"
MAX_BYTES = 2 * 1024 * 1024

SECURITY_HEADERS = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "geolocation=(), camera=(), microphone=(), payment=()",
    "cross-origin-opener-policy": "same-origin",
    "content-security-policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    ),
}

DEMO_CASES = [
    {"key": "invoice", "file": "real-payment-lure.eml", "label": "Payment lure", "note": "Real phishing email, free mail sender"},
    {"key": "cloud", "file": "real-cloud-suspension.eml", "label": "Suspended account", "note": "Real phishing email, no SPF, DKIM or DMARC"},
    {"key": "payout", "file": "real-payout-lure.eml", "label": "Payout claim", "note": "Real phishing email, broken DKIM"},
]


def _paginate(items: list, page: int = 1, size: int = 10):
    total = len(items)
    pages = max(1, (total + size - 1) // size)
    try:
        num = int(page or 1)
    except (TypeError, ValueError):
        num = 1
    num = max(1, min(num, pages))
    start = (num - 1) * size
    return items[start:start + size], num, pages, total


def _plain_action_words(text: str) -> str:
    out = text or ""
    for code, phrase in ACTION_PHRASES.items():
        out = re.sub(r"(?<![A-Za-z0-9_])" + re.escape(code) + r"(?![A-Za-z0-9_])", phrase, out)
    return out


def _clean_watch_message(msg: str) -> str:
    text = (msg or "").strip()
    low = text.lower()
    if any(x in low for x in ("authenticationfailed", "authentication failed", "invalid credentials", "invalid login")):
        return "Mail server refused the sign-in. Check the username and app password."
    if text.startswith("error: b'") or text.startswith('error: b"'):
        text = text[8:].strip("'\"")
    return text[:220]


WATCH_KIND_LABELS = {
    "mailbox": "Mailbox over IMAP", "microsoft": "Microsoft 365 mailbox", "workspace": "Google Workspace mailbox",
    "domain": "Domain watch", "lookalike": "Lookalike domain watch", "entra_signin": "Microsoft sign-in watch",
    "workspace_audit": "Google Workspace sign-in watch",
}
WATCH_STATUS_LABELS = {"ok": "OK", "limit": "Limit reached", "error": "Needs attention"}


def create_app(data_dir: str | None = None, online: bool | None = None) -> FastAPI:
    app = FastAPI(title="Hold", docs_url=None, redoc_url=None)
    app.mount("/static", StaticFiles(directory=str(HERE / "static")), name="static")
    templates = Jinja2Templates(directory=str(HERE / "templates"))

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException):
        if request.url.path.startswith("/api/"):
            return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=dict(exc.headers or {}))
        if exc.status_code == 404:
            return templates.TemplateResponse(request, "404.html", _ctx(request), status_code=404)
        message = {403: "You do not have access to this page.", 405: "That method is not allowed here."}.get(exc.status_code, str(exc.detail))
        return HTMLResponse(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            "<title>Hold</title></head><body><h1>%s</h1><p><a href=\"/\">Open Hold</a></p></body></html>" % message,
            status_code=exc.status_code, headers=SECURITY_HEADERS,
        )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        token = request.cookies.get("hold_csrf") or ""
        fresh = len(token) < 20
        if fresh:
            token = secrets.token_urlsafe(24)
        request.state.csrf_token = token
        if request.method == "POST":
            said = request.headers.get("origin") or request.headers.get("referer") or ""
            host = request.headers.get("host", "")
            if said and said.split("//")[-1].split("/")[0] != host:
                return JSONResponse(status_code=403, content={"detail": "This form came from another site."}, headers=SECURITY_HEADERS)
        response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        if not request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store"
        if fresh:
            response.set_cookie("hold_csrf", token, httponly=True, samesite="lax",
                                secure=request.url.scheme == "https", max_age=60 * 60 * 12)
        return response
    hold = Hold(data_dir, online=online)
    vault = Vault(hold.data_dir)
    team = Team(hold.data_dir, vault.key)

    auth_lock = threading.Lock()
    auth_fails: dict[str, list[float]] = {}

    def _client_ip(request: Request) -> str:
        ip = (request.headers.get("x-forwarded-for", "") or "").split(",")[0].strip()
        if not ip:
            ip = (request.headers.get("x-real-ip", "") or "").strip()
        if not ip and request.client:
            ip = request.client.host or ""
        return ip or "unknown"

    def _auth_key(request: Request, email: str) -> str:
        return _client_ip(request) + "|" + (email or "").strip().lower()

    def _auth_blocked(key: str) -> bool:
        now = time.time()
        with auth_lock:
            hits = [t for t in auth_fails.get(key, []) if now - t < 600]
            if hits:
                auth_fails[key] = hits
            else:
                auth_fails.pop(key, None)
            if len(auth_fails) > 10000:
                auth_fails.clear()
            return len(hits) >= 5

    def _auth_note_fail(key: str) -> None:
        now = time.time()
        with auth_lock:
            hits = [t for t in auth_fails.get(key, []) if now - t < 600]
            hits.append(now)
            auth_fails[key] = hits

    def _auth_clear(key: str) -> None:
        with auth_lock:
            auth_fails.pop(key, None)

    def _session(uid: int) -> str:
        msg = "%d.%d" % (uid, int(time.time()) + 8 * 3600)
        sig = hmac.new(vault.key, msg.encode(), hashlib.sha256).hexdigest()[:32]
        return msg + "." + sig

    def _actor(request: Request):
        raw = request.cookies.get("hold_vault_session", "")
        parts = raw.rsplit(".", 1)
        if len(parts) != 2:
            return None
        msg, sig = parts
        good = hmac.new(vault.key, msg.encode(), hashlib.sha256).hexdigest()[:32]
        if not hmac.compare_digest(sig, good):
            return None
        try:
            uid, exp = msg.split(".")
            if int(exp) < time.time():
                return None
            return vault.user_by_id(int(uid))
        except Exception:
            return None

    def _team_actor(request: Request):
        return team.user_from_session(request.cookies.get("hold_team_session", ""))

    def _team_org_id(request: Request) -> str:
        actor = _team_actor(request)
        return actor["org_id"] if actor else ""

    def _public_check_subject(request: Request) -> str:
        if not (os.environ.get("HOLD_DB_URL", "") or os.environ.get("HOLD_VAULT_DB_URL", "")).strip():
            return "local"
        ip = (request.headers.get("x-forwarded-for", "") or "").split(",")[0].strip()
        if not ip:
            ip = (request.headers.get("x-real-ip", "") or "").strip()
        if not ip and request.client:
            ip = request.client.host or ""
        salt = os.environ.get("HOLD_API_KEY", "") or "hold-public"
        return "public:" + hashlib.sha256((salt + ":" + ip).encode("utf-8")).hexdigest()[:24]

    def _team_ctx(request: Request, actor: dict, **kw):
        usage = team.usage(actor["org_id"])
        base = dict(user=actor, org=usage["org"], usage=usage, plan=usage["plan"],
                    unread_alerts=usage.get("unread_alerts", 0),
                    can_manage=actor.get("role") in ("owner", "admin"))
        base.update(kw)
        return _ctx(request, **base)

    def _check_result_text(report: dict) -> str:
        verdict = report.get("verdict", "")
        subject = (report.get("email") or {}).get("subject", "") or "(no subject)"
        parts = ["%s: %s. Score %s." % (verdict, subject[:120], report.get("score", 0))]
        headline = report.get("headline") or ""
        if headline:
            parts.append(headline)
        for line in report.get("summary") or []:
            if line:
                parts.append(str(line))
        findings = report.get("findings") or []
        if findings:
            titles = [str(f.get("title", "")) for f in findings if f.get("title")]
            if titles:
                parts.append("Findings: " + "; ".join(titles[:4]) + ".")
        if not report.get("own_mail"):
            auth = report.get("auth") or {}
            spf = (auth.get("spf") or {}).get("result") or "unknown"
            dkim = (auth.get("dkim") or {}).get("status") or "unknown"
            dmarc = "pass" if (auth.get("dmarc") or {}).get("pass") else "fail"
            parts.append("Sender checks: SPF %s, DKIM %s, DMARC %s." % (spf, dkim, dmarc))
        return " ".join(parts)

    def _case_allowed(request: Request, case_id: str) -> bool:
        org_id = hold.case_org(case_id)
        if not org_id:
            return True
        actor = _team_actor(request)
        return bool(actor and actor["org_id"] == org_id)

    def _chart_from_form(form) -> dict:
        return {k: form.get(k, "") for k in DEMOGRAPHIC + VITALS + CLINICAL}

    def _client_ip(request: Request) -> str:
        xff = request.headers.get("x-forwarded-for", "")
        if xff:
            return xff.split(",")[0].strip()[:64]
        real = request.headers.get("x-real-ip", "")
        if real:
            return real.strip()[:64]
        try:
            return (request.client.host or "")[:64]
        except Exception:
            return ""

    def _audit(actor: dict | None, action: str, target: str = "", meta: dict | None = None, request: Request | None = None):
        try:
            if actor and actor.get("org_id"):
                team.log_event(actor["org_id"], actor, action, target, meta or {}, _client_ip(request) if request else "")
        except Exception:
            pass

    def _ctx(request: Request, **kw):
        base = {"request": request, "demo": DEMO_CASES, "own_domains": config.OWN_DOMAINS,
                "csrf_token": getattr(request.state, "csrf_token", "")}
        base.update(kw)
        base.setdefault("mfa", mfa_required())
        return base

    @app.get("/robots.txt", include_in_schema=False)
    @app.head("/robots.txt", include_in_schema=False)
    def robots_txt():
        return Response("User-agent: *\nAllow: /\nDisallow: /team\nDisallow: /vault\nDisallow: /case/\nSitemap: https://hold-woad.vercel.app/sitemap.xml\n", media_type="text/plain")

    @app.get("/sitemap.xml", include_in_schema=False)
    @app.head("/sitemap.xml", include_in_schema=False)
    def sitemap_xml(request: Request):
        base = str(request.base_url).rstrip("/")
        paths = ["/", "/cases", "/devices", "/domain", "/limits", "/agreement", "/hospitals", "/message", "/suppliers", "/privacy"]
        body = '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        for p in paths:
            body += "  <url><loc>%s%s</loc></url>\n" % (base, p)
        body += "</urlset>\n"
        return Response(body, media_type="application/xml")

    @app.get("/favicon.ico", include_in_schema=False)
    @app.head("/favicon.ico", include_in_schema=False)
    def favicon():
        return FileResponse(HERE / "static" / "logo.png", media_type="image/png")

    @app.get("/healthz")
    @app.head("/healthz")
    def healthz():
        store = "postgres" if (os.environ.get("HOLD_DB_URL") or os.environ.get("HOLD_VAULT_DB_URL")) else "sqlite"
        enquiry = bool((os.environ.get("HOLD_NAME_ENQUIRY_URL") or "").strip() or (os.environ.get("HOLD_PAYSTACK_SECRET_KEY") or "").strip())
        return {"ok": True, "service": "hold", "store": store, "name_enquiry": enquiry, "mfa": mfa_required()}

    @app.get("/", response_class=HTMLResponse)
    @app.head("/", response_class=HTMLResponse)
    def index(request: Request, error: str = ""):
        return templates.TemplateResponse(request, "index.html", _ctx(request, error=error))

    @app.get("/cases", response_class=HTMLResponse)
    @app.head("/cases", response_class=HTMLResponse)
    def cases_page(request: Request, page: int = 1):
        actor = _team_actor(request)
        if actor:
            size = 10
            total = hold.cases_count(actor["org_id"])
            pages = max(1, (total + size - 1) // size)
            page = max(1, min(int(page or 1), pages))
            cases = hold.cases(size, actor["org_id"], (page - 1) * size)
            return templates.TemplateResponse(request, "cases.html", _team_ctx(request, actor, cases=cases, page=page, pages=pages, total_cases=total))
        return templates.TemplateResponse(request, "cases.html", _ctx(request, cases=[], actor=None))

    def _ios_gmail_state(actor: dict | None) -> dict:
        if not actor:
            return {"signed_in": False, "gmail": None, "alerts": []}
        org_id = actor["org_id"]
        gmail = None
        for w in team.watchers(org_id):
            cfg = w.get("config") or {}
            if w.get("kind") == "mailbox" and "gmail" in str(cfg.get("host", "")).lower():
                gmail = {
                    "id": w.get("id"), "label": w.get("label", ""), "username": cfg.get("username", ""),
                    "last_run": w.get("last_run", ""), "last_status": w.get("last_status", ""),
                    "last_message": w.get("last_message", ""),
                }
                break
        alerts = []
        for a in team.alerts(org_id, limit=8):
            alerts.append({"id": a.get("id"), "case_id": a.get("case_id", ""), "severity": a.get("severity", ""),
                           "title": a.get("title", ""), "body": a.get("body", ""), "created_at": a.get("created_at", ""),
                           "read": int(a.get("read") or 0)})
        return {"signed_in": True, "gmail": gmail, "alerts": alerts}

    @app.get("/ios", response_class=HTMLResponse)
    @app.head("/ios", response_class=HTMLResponse)
    def ios_page(request: Request, msg: str = "", err: str = ""):
        actor = _team_actor(request)
        state = _ios_gmail_state(actor)
        return templates.TemplateResponse(request, "ios.html", _ctx(
            request, actor=actor, gmail=state["gmail"], ios_alerts=state["alerts"], msg=msg, err=err))

    @app.get("/ios/status")
    def ios_status(request: Request):
        actor = _team_actor(request)
        state = _ios_gmail_state(actor)
        return JSONResponse({"ok": True, **state}, headers={**SECURITY_HEADERS, "Cache-Control": "no-store"})

    @app.post("/ios/gmail/connect")
    def ios_gmail_connect(request: Request, email: str = Form(""), app_password: str = Form(""),
                          csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/ios?err=" + quote_plus("Sign in to your workspace first.") + "#gmail", status_code=303)
        try:
            team.require_write(actor)
        except TeamError as exc:
            return RedirectResponse("/ios?err=" + quote_plus(str(exc)) + "#gmail", status_code=303)
        email = email.strip().lower()
        password = re.sub(r"\s+", "", app_password or "")
        if not re.match(r"^[^@\s]+@(gmail\.com|googlemail\.com)$", email):
            return RedirectResponse("/ios?err=" + quote_plus("Use a Gmail address like you@gmail.com.") + "#gmail", status_code=303)
        if len(password) < 16:
            return RedirectResponse("/ios?err=" + quote_plus("Paste the 16-character Google app password.") + "#gmail", status_code=303)
        existing = None
        for w in team.watchers(actor["org_id"]):
            cfg = w.get("config") or {}
            if w.get("kind") == "mailbox" and str(cfg.get("username", "")).lower() == email:
                existing = w
                break
        if existing:
            return RedirectResponse("/ios?msg=" + quote_plus("This Gmail inbox is already connected.") + "#gmail", status_code=303)
        try:
            made = team.add_mailbox_watch(actor, "Gmail on iPhone", "imap.gmail.com", 993, email, password)
        except TeamError as exc:
            return RedirectResponse("/ios?err=" + quote_plus(str(exc)) + "#gmail", status_code=303)
        results = team.run_watches(hold, online=hold.online, watch_id=made["id"], org_id=actor["org_id"])
        r = results[0] if results else {"ok": False, "error": "First check did not run."}
        if not r.get("ok"):
            team.delete_watch(actor, made["id"])
            return RedirectResponse("/ios?err=" + quote_plus("Gmail sign-in failed. Use a Google app password, not your normal Gmail password.") + "#gmail", status_code=303)
        _audit(actor, "watch.created", "Gmail on iPhone", {"kind": "mailbox", "watch_id": made.get("id"), "source": "ios"}, request)
        _audit(actor, "watch.run", "Gmail on iPhone", {"kind": "mailbox", "alerts": r.get("alerts", 0), "source": "ios"}, request)
        text = "Gmail connected. %d new mail checked, %d alert(s)." % (r.get("checked", 0), r.get("alerts", 0))
        if r.get("limited"):
            text += " Daily check limit reached. More mail will wait."
        return RedirectResponse("/ios?msg=" + quote_plus(text) + "#gmail", status_code=303)

    @app.post("/ios/gmail/run")
    def ios_gmail_run(request: Request, watch_id: int = Form(0), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/ios?err=" + quote_plus("Sign in to your workspace first.") + "#gmail", status_code=303)
        try:
            team.require_write(actor)
        except TeamError as exc:
            return RedirectResponse("/ios?err=" + quote_plus(str(exc)) + "#gmail", status_code=303)
        results = team.run_watches(hold, online=hold.online, watch_id=watch_id, org_id=actor["org_id"])
        if not results or not results[0].get("ok"):
            err = (results[0].get("error") if results else "Watch not found") or "Check failed"
            return RedirectResponse("/ios?err=" + quote_plus("Gmail check failed: " + str(err)[:160]) + "#gmail", status_code=303)
        r = results[0]
        _audit(actor, "watch.run", "Gmail on iPhone", {"kind": "mailbox", "alerts": r.get("alerts", 0), "source": "ios"}, request)
        text = "Gmail checked: %d new mail, %d alert(s)." % (r.get("checked", 0), r.get("alerts", 0))
        return RedirectResponse("/ios?msg=" + quote_plus(text) + "#gmail", status_code=303)

    @app.post("/ios/gmail/disconnect")
    def ios_gmail_disconnect(request: Request, watch_id: int = Form(0), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/ios?err=" + quote_plus("Sign in to your workspace first.") + "#gmail", status_code=303)
        try:
            team.require_write(actor)
        except TeamError as exc:
            return RedirectResponse("/ios?err=" + quote_plus(str(exc)) + "#gmail", status_code=303)
        row = team.watch_raw(watch_id, actor["org_id"])
        if not row or row.get("kind") != "mailbox":
            return RedirectResponse("/ios?err=" + quote_plus("Gmail connection not found.") + "#gmail", status_code=303)
        team.delete_watch(actor, watch_id)
        _audit(actor, "watch.removed", "Gmail on iPhone", {"kind": "mailbox", "watch_id": watch_id, "source": "ios"}, request)
        return RedirectResponse("/ios?msg=" + quote_plus("Gmail disconnected. The saved app password was removed.") + "#gmail", status_code=303)

    @app.get("/sw.js")
    def service_worker():
        return FileResponse(HERE / "static" / "sw.js", media_type="application/javascript",
                            headers={"Service-Worker-Allowed": "/", "Cache-Control": "no-cache", **SECURITY_HEADERS})

    @app.get("/manifest.webmanifest")
    def manifest_file():
        return FileResponse(HERE / "static" / "ios.webmanifest", media_type="application/manifest+json",
                            headers={"Cache-Control": "no-cache"})

    @app.get("/devices", response_class=HTMLResponse)
    @app.head("/devices", response_class=HTMLResponse)
    def devices_page(request: Request):
        return templates.TemplateResponse(request, "devices.html", _ctx(request))

    def _csrf_fail(request: Request, given: str):
        if not given or not hmac.compare_digest(given, request.cookies.get("hold_csrf", "")):
            return HTMLResponse("<h1>This form cannot be used</h1><p>Open the page again and send it from there.</p>",
                                status_code=403, headers=SECURITY_HEADERS)
        return None

    @app.post("/check")
    async def check(request: Request, raw: str = Form(""), file: UploadFile | None = File(None), password: str = Form(""), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        data = b""
        name = ""
        if file is not None and file.filename:
            data = await file.read(MAX_BYTES + 1)
            name = file.filename
        if not data and raw.strip():
            data = raw.encode("utf-8", errors="replace")
            name = "pasted-email.eml"
        if not data:
            return RedirectResponse("/?error=Add+an+email+file+or+paste+the+email#check", status_code=303)
        if len(data) > MAX_BYTES:
            return RedirectResponse("/?error=That+file+is+too+big.+Keep+it+under+2+MB#check", status_code=303)
        actor = _team_actor(request)
        org_id = ""
        subject = ""
        if actor:
            try:
                team.consume_check(actor["org_id"])
            except TeamError as exc:
                return RedirectResponse("/?error=" + quote_plus(str(exc)) + "#check", status_code=303)
            org_id = actor["org_id"]
        else:
            subject = _public_check_subject(request)
        try:
            report = hold.check(data, name, org_id=org_id, subject=subject, password=password)
        except DailyLimitError as exc:
            return RedirectResponse("/?error=" + quote_plus(str(exc)) + "#check", status_code=303)
        return RedirectResponse("/case/" + report["case_id"], status_code=303)

    @app.get("/demo/{key}")
    def demo(key: str):
        for d in DEMO_CASES:
            if d["key"] == key:
                p = DEMO_DIR / d["file"]
                if not p.exists():
                    raise HTTPException(404, "Demo file missing")
                raw = p.read_bytes()
                reused = hold.recent_public_case(raw, d["file"])
                if reused:
                    return RedirectResponse("/case/" + reused, status_code=303)
                try:
                    report = hold.check(raw, d["file"], subject="")
                except Exception:
                    return RedirectResponse("/cases?err=" + quote_plus("The sample check did not finish. Try again in a minute."), status_code=303)
                return RedirectResponse("/case/" + report["case_id"], status_code=303)
        raise HTTPException(404, "Unknown demo")

    @app.get("/case/{case_id}", response_class=HTMLResponse)
    def case_page(request: Request, case_id: str, msg: str = ""):
        if not _case_allowed(request, case_id):
            raise HTTPException(403, "Sign in to the team workspace that owns this case.")
        report = hold.case(case_id)
        if not report:
            return HTMLResponse(
                "<h1>Case not found</h1><p>This case was removed or the link is old. Open Hold and check the email again.</p>"
                "<p><a href=\"/\">Open Hold</a></p>", status_code=404)
        org_id = hold.case_org(case_id)
        sender = (report.get("email") or {})
        trusted = hold.is_trusted_sender(org_id or "public", sender.get("from_addr", ""), sender.get("from_domain", ""))
        ml_now = hold.ml_status(org_id or "public")
        return templates.TemplateResponse(request, "report.html",
                                          _ctx(request, r=report, case_id=case_id, msg=msg,
                                               trusted_sender=trusted, case_org_id=org_id, ml_status=ml_now))

    @app.post("/case/{case_id}/legitimate")
    def case_legitimate(request: Request, case_id: str, csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        if not _case_allowed(request, case_id):
            raise HTTPException(403, "Sign in to the team workspace that owns this case.")
        report = hold.case(case_id)
        if not report:
            raise HTTPException(404, "Case not found.")
        org_id = hold.case_org(case_id)
        actor = _team_actor(request)
        if org_id:
            if not actor or actor["org_id"] != org_id:
                raise HTTPException(403, "Sign in to the team workspace that owns this case.")
            try:
                team.require_write(actor)
            except TeamError as exc:
                return RedirectResponse("/case/%s?msg=%s" % (case_id, quote_plus(str(exc))), status_code=303)
        sender = report.get("email") or {}
        from_addr = (sender.get("from_addr") or "").strip().lower()
        if not from_addr or "@" not in from_addr:
            return RedirectResponse("/case/%s?msg=%s" % (case_id, quote_plus("Hold could not read the sender address.")), status_code=303)
        hold.trust_sender(org_id or "public", from_addr, "", (actor or {}).get("email", "") or "public")
        learned = hold.feedback(case_id, 0, scope=org_id or "public")
        if actor and org_id and actor.get("org_id") == org_id:
            _audit(actor, "sender.trusted", from_addr, {"case_id": case_id}, request)
            _audit(actor, "case.feedback", case_id, {"label": "legitimate", "model_ready": bool(learned.get("ready")), "examples": learned.get("examples", 0)}, request)
        return RedirectResponse("/case/%s?msg=%s" % (case_id, quote_plus("Sender saved. Hold will not flag this sender again. Feedback saved for the learned model.")), status_code=303)

    @app.post("/case/{case_id}/feedback")
    def case_feedback(request: Request, case_id: str, label: str = Form(""), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        if not _case_allowed(request, case_id):
            raise HTTPException(403, "Sign in to the team workspace that owns this case.")
        report = hold.case(case_id)
        if not report:
            raise HTTPException(404, "Case not found.")
        org_id = hold.case_org(case_id)
        actor = _team_actor(request)
        if org_id:
            if not actor or actor["org_id"] != org_id:
                raise HTTPException(403, "Sign in to the team workspace that owns this case.")
            try:
                team.require_write(actor)
            except TeamError as exc:
                return RedirectResponse("/case/%s?msg=%s" % (case_id, quote_plus(str(exc))), status_code=303)
        value = (label or "").strip().lower()
        if value not in ("phishing", "legitimate", "phish", "legit"):
            return RedirectResponse("/case/%s?msg=%s" % (case_id, quote_plus("Choose phishing or legitimate.")), status_code=303)
        result = hold.feedback(case_id, 1 if value in ("phishing", "phish") else 0, scope=org_id or "public")
        if actor and org_id and actor.get("org_id") == org_id:
            _audit(actor, "case.feedback", case_id, {"label": result.get("label"), "model_ready": bool(result.get("ready")), "examples": result.get("examples", 0)}, request)
        if result.get("ready"):
            msg = "Feedback saved. The learned model now uses %d labels in this workspace." % int(result.get("examples") or 0)
        else:
            msg = "Feedback saved. Hold needs more labels before the learned model starts (%d so far)." % int(result.get("examples") or 0)
        return RedirectResponse("/case/%s?msg=%s" % (case_id, quote_plus(msg)), status_code=303)

    @app.get("/case/{case_id}/evidence.pdf")
    def case_pdf(request: Request, case_id: str):
        if not _case_allowed(request, case_id):
            raise HTTPException(403, "Sign in to the team workspace that owns this case.")
        actor = _team_actor(request)
        if actor and hold.case_org(case_id) == actor.get("org_id"):
            _audit(actor, "evidence.exported", case_id, {"format": "pdf"}, request)
        p = hold.pdf_path(case_id)
        if p.exists():
            return FileResponse(str(p), media_type="application/pdf", filename="hold-evidence-%s.pdf" % case_id)
        report = hold.case(case_id)
        if not report:
            return HTMLResponse(
                "<h1>Case not found</h1><p>This case was removed or the link is old. Open Hold and check the email again.</p>"
                "<p><a href=\"/\">Open Hold</a></p>", status_code=404)
        buf = BytesIO()
        build_pdf(report, case_id, buf, report.get("custody"))
        return Response(content=buf.getvalue(), media_type="application/pdf",
                        headers={"Content-Disposition": 'attachment; filename="hold-evidence-%s.pdf"' % case_id})

    @app.get("/case/{case_id}/recall-letter.pdf")
    def case_recall_pdf(request: Request, case_id: str):
        if not _case_allowed(request, case_id):
            raise HTTPException(403, "Sign in to the team workspace that owns this case.")
        actor = _team_actor(request)
        if actor and hold.case_org(case_id) == actor.get("org_id"):
            _audit(actor, "evidence.exported", case_id, {"format": "recall-letter"}, request)
        report = hold.case(case_id)
        if not report:
            return HTMLResponse(
                "<h1>Case not found</h1><p>This case was removed or the link is old. Open Hold and check the email again.</p>"
                "<p><a href=\"/\">Open Hold</a></p>", status_code=404)
        cached = hold.recall_path(case_id)
        if cached.exists():
            return FileResponse(str(cached), media_type="application/pdf", filename="hold-recall-%s.pdf" % case_id)
        try:
            buf = BytesIO()
            build_recall_letter(report, buf)
            data = buf.getvalue()
            cached.parent.mkdir(parents=True, exist_ok=True)
            cached.write_bytes(data)
        except Exception:
            return HTMLResponse(
                "<h1>Recall letter could not be built</h1><p>Open the case and try again. The evidence pack is still available.</p>"
                "<p><a href=\"/case/%s\">Open the case</a></p>" % case_id, status_code=500)
        return Response(content=data, media_type="application/pdf",
                        headers={"Content-Disposition": 'attachment; filename="hold-recall-%s.pdf"' % case_id})

    @app.get("/case/{case_id}/report.json")
    def case_json(request: Request, case_id: str):
        if not _case_allowed(request, case_id):
            raise HTTPException(403, "Sign in to the team workspace that owns this case.")
        actor = _team_actor(request)
        if actor and hold.case_org(case_id) == actor.get("org_id"):
            _audit(actor, "evidence.exported", case_id, {"format": "json"}, request)
        report = hold.case(case_id)
        if not report:
            return JSONResponse({"detail": "Case not found. It may have been removed. Open Hold and check the email again."}, status_code=404)
        return JSONResponse(report)

    @app.post("/api/v1/check")
    async def api_check(request: Request, file: UploadFile | None = File(None), expected_account: str = Form(""),
                        expected_bank: str = Form(""), expected_domain: str = Form(""), supplier: str = Form(""),
                        password: str = Form("")):
        wanted = os.environ.get("HOLD_API_KEY", "")
        given = request.headers.get("x-api-key", "")
        is_master = bool(wanted and given and hmac.compare_digest(given, wanted))
        org = None
        if not is_master:
            org, _keyrow = team.api_key_org(given)
            if not org:
                return JSONResponse({"detail": "A valid X-API-Key header is needed."}, status_code=401, headers=SECURITY_HEADERS)
        data = b""
        name = ""
        if file is not None and file.filename:
            data = await file.read(MAX_BYTES + 1)
            name = file.filename
        if not data:
            try:
                body = await request.json()
            except Exception:
                body = {}
            if isinstance(body, dict):
                raw = body.get("raw", "")
                if isinstance(raw, str) and raw.strip():
                    data = raw.encode("utf-8", errors="replace")
                    name = "api-email.eml"
                expected_account = body.get("expected_account", expected_account) or expected_account
                expected_bank = body.get("expected_bank", expected_bank) or expected_bank
                expected_domain = body.get("expected_domain", expected_domain) or expected_domain
                supplier = body.get("supplier", supplier) or supplier
                password = body.get("password", password) or password
        if not data or len(data) > MAX_BYTES:
            return JSONResponse({"detail": "Send a .eml file or raw email text under 2 MB."}, status_code=422, headers=SECURITY_HEADERS)
        if b"From:" not in data[:20000] and b"from:" not in data[:20000]:
            return JSONResponse({"detail": "That does not look like a full email with headers."}, status_code=422, headers=SECURITY_HEADERS)
        extra = []
        if expected_account or expected_bank or expected_domain or supplier:
            extra.append({"id": 0, "name": supplier or "Expected supplier", "domain": expected_domain.strip().lower(),
                          "email": "", "bank": expected_bank.strip(), "account": expected_account.strip(), "phone": ""})
        if org:
            try:
                team.consume_check(org["id"])
            except TeamError as exc:
                return JSONResponse({"detail": str(exc)}, status_code=exc.status, headers=SECURITY_HEADERS)
        report = hold.check(data, name, org_id=org["id"] if org else "", extra_suppliers=extra, subject="", password=password)
        if org and report["verdict"] in ("HOLD", "CHECK"):
            subject = (report.get("email") or {}).get("subject", "") or "(no subject)"
            sender = (report.get("email") or {}).get("from_addr", "") or "unknown sender"
            team.add_alert(org["id"], report["case_id"], "api", report["verdict"],
                           "%s email: %s" % (report["verdict"], subject[:180]),
                           "%s — from %s. Score %s. Case %s." % (subject, sender, report["score"], report["case_id"]))
        out = {"case_id": report["case_id"], "verdict": report["verdict"], "score": report["score"],
               "headline": report["headline"], "summary": report["summary"], "findings": report["findings"],
               "report_url": "/case/" + report["case_id"],
               "evidence_pdf_url": "/case/" + report["case_id"] + "/evidence.pdf",
               "report_json_url": "/case/" + report["case_id"] + "/report.json"}
        if org:
            usage = team.usage(org["id"])
            out["checks_left"] = usage["checks_left"]
            out["org_id"] = org["id"]
        return JSONResponse(out, headers=SECURITY_HEADERS)


    def _pay_org(request: Request):
        wanted = os.environ.get("HOLD_API_KEY", "")
        given = request.headers.get("x-api-key", "")
        if wanted and given and hmac.compare_digest(given, wanted):
            return None, True
        org, _keyrow = team.api_key_org(given)
        if not org:
            return None, False
        return org, False

    async def _body_dict(request: Request) -> dict:
        try:
            body = await request.json()
        except Exception:
            body = None
        if isinstance(body, dict):
            return body
        try:
            form = await request.form()
        except Exception:
            return {}
        return {key: form.get(key) for key in form.keys()}

    @app.post("/api/v1/pay-check")
    async def api_pay_check(request: Request):
        org, is_master = _pay_org(request)
        if not org and not is_master:
            return JSONResponse({"detail": "A valid X-API-Key header is needed."}, status_code=401, headers=SECURITY_HEADERS)
        body = await _body_dict(request)
        org_id = org["id"] if org else str(body.get("org_id") or "")
        try:
            out = check_payment(hold.db_path, org_id, body)
        except PayError as exc:
            return JSONResponse({"detail": exc.detail}, status_code=exc.status, headers=SECURITY_HEADERS)
        return JSONResponse(out, headers=SECURITY_HEADERS)

    @app.post("/api/v1/pay-release")
    async def api_pay_release(request: Request):
        org, is_master = _pay_org(request)
        if not org and not is_master:
            return JSONResponse({"detail": "A valid X-API-Key header is needed."}, status_code=401, headers=SECURITY_HEADERS)
        body = await _body_dict(request)
        org_id = org["id"] if org else str(body.get("org_id") or "")
        try:
            out = release_payment(hold.db_path, org_id, body)
        except PayError as exc:
            return JSONResponse({"detail": exc.detail}, status_code=exc.status, headers=SECURITY_HEADERS)
        return JSONResponse(out, headers=SECURITY_HEADERS)

    @app.post("/api/v1/pay-verify")
    async def api_pay_verify(request: Request):
        org, is_master = _pay_org(request)
        if not org and not is_master:
            return JSONResponse({"detail": "A valid X-API-Key header is needed."}, status_code=401, headers=SECURITY_HEADERS)
        body = await _body_dict(request)
        org_id = org["id"] if org else str(body.get("org_id") or "")
        try:
            out = verify_payment(hold.db_path, org_id, body)
        except PayError as exc:
            return JSONResponse({"detail": exc.detail}, status_code=exc.status, headers=SECURITY_HEADERS)
        return JSONResponse(out, headers=SECURITY_HEADERS)

    def _master_ok(request: Request) -> bool:
        wanted = os.environ.get("HOLD_API_KEY", "")
        given = request.headers.get("x-api-key", "")
        return bool(wanted and given and hmac.compare_digest(given, wanted))

    @app.get("/api/v1/orgs")
    def api_orgs(request: Request):
        if not _master_ok(request):
            return JSONResponse({"detail": "A valid master X-API-Key header is needed."}, status_code=401, headers=SECURITY_HEADERS)
        out = []
        for org in team.list_orgs():
            u = team.usage(org["id"])
            out.append({
                "id": org["id"], "name": org.get("name", ""), "email": org.get("email", ""),
                "plan": org.get("plan", "free"), "checks_used": u["checks_used"], "checks_limit": u["checks_limit"],
                "members": u["members"], "suppliers": u["suppliers"], "watches": u["watches"], "api_keys": u["api_keys"],
                "created_at": org.get("created_at", ""), "upgrade_requests": team.upgrade_requests(org["id"]),
            })
        return JSONResponse({"orgs": out}, headers=SECURITY_HEADERS)

    @app.post("/api/v1/orgs/{org_id}/plan")
    async def api_org_plan(request: Request, org_id: str):
        if not _master_ok(request):
            return JSONResponse({"detail": "A valid master X-API-Key header is needed."}, status_code=401, headers=SECURITY_HEADERS)
        plan = ""
        try:
            body = await request.json()
            if isinstance(body, dict):
                plan = str(body.get("plan", "") or "")
        except Exception:
            form = await request.form()
            plan = str(form.get("plan", "") or "")
        if not plan:
            plan = request.query_params.get("plan", "")
        try:
            team.set_plan(org_id.upper(), plan)
        except TeamError as exc:
            return JSONResponse({"detail": str(exc)}, status_code=exc.status, headers=SECURITY_HEADERS)
        u = team.usage(org_id.upper())
        return JSONResponse({"ok": True, "org_id": org_id.upper(), "plan": plan, "usage": u}, headers=SECURITY_HEADERS)

    def _cron_ok(request: Request) -> bool:
        secret = os.environ.get("HOLD_CRON_SECRET", "") or os.environ.get("CRON_SECRET", "")
        if not secret:
            return False
        given = request.headers.get("x-cron-secret", "")
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            given = auth.split(" ", 1)[1].strip()
        if not given:
            given = request.query_params.get("secret", "")
        return bool(given) and hmac.compare_digest(given, secret)

    @app.api_route("/api/cron/watch", methods=["GET", "POST"])
    def cron_watch(request: Request):
        secret = os.environ.get("HOLD_CRON_SECRET", "") or os.environ.get("CRON_SECRET", "")
        if not secret:
            return JSONResponse({"detail": "Cron secret is not set on the server."}, status_code=503, headers=SECURITY_HEADERS)
        if not _cron_ok(request):
            return JSONResponse({"detail": "A valid cron secret is needed."}, status_code=401, headers=SECURITY_HEADERS)
        results = team.run_watches(hold, online=hold.online)
        desk = []
        try:
            desk = team.desk_tick()
        except Exception as exc:
            desk = [{"error": str(exc)[:200]}]
        return JSONResponse({"ok": True, "ran": len(results), "results": results, "desk": desk}, headers=SECURITY_HEADERS)

    @app.get("/hospitals", response_class=HTMLResponse)
    @app.head("/hospitals", response_class=HTMLResponse)
    def hospitals_page(request: Request):
        return templates.TemplateResponse(request, "hospitals.html", _ctx(request))

    @app.get("/team/suppliers", response_class=HTMLResponse)
    @app.get("/app/suppliers", response_class=HTMLResponse)
    def team_suppliers_page(request: Request, msg: str = "", err: str = "", page: int = 1):
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        all_rows = hold.suppliers(actor["org_id"])
        rows, page, pages, total_suppliers = _paginate(all_rows, page)
        for s in rows:
            s["calls"] = hold.calls(int(s["id"]), 5)
        trusted = hold.trusted_senders(actor["org_id"])
        return templates.TemplateResponse(request, "team_suppliers.html",
                                          _team_ctx(request, actor, suppliers=rows, trusted=trusted, msg=msg, err=err,
                                                    page=page, pages=pages, total_suppliers=total_suppliers, outcomes=OUTCOMES))

    @app.post("/team/trusted/add")
    @app.post("/app/trusted/add")
    def team_trusted_add(request: Request, sender: str = Form(""), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        try:
            team.require_write(actor)
        except TeamError as exc:
            return RedirectResponse("/team/suppliers?err=" + quote_plus(str(exc)), status_code=303)
        val = (sender or "").strip().lower()
        if "@" in val:
            if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", val):
                return RedirectResponse("/team/suppliers?err=" + quote_plus("Type a real email address or company domain."), status_code=303)
            email, domain = val, ""
        else:
            domain = val.lstrip("@").rstrip(".")
            if not re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", domain):
                return RedirectResponse("/team/suppliers?err=" + quote_plus("Type a real email address like name@company.com or a domain like company.com."), status_code=303)
            email = ""
        try:
            made = hold.trust_sender(actor["org_id"], email=email, domain=domain, created_by=actor.get("email", ""))
        except Exception as exc:
            return RedirectResponse("/team/suppliers?err=" + quote_plus("Could not save that trusted sender: " + str(exc)[:120]), status_code=303)
        _audit(actor, "sender.trusted", email or domain, {"email": email, "domain": domain, "sender_id": (made or {}).get("id")}, request)
        return RedirectResponse("/team/suppliers?msg=" + quote_plus("Trusted sender saved. Routine checks for this sender are waived; high-risk findings still apply."), status_code=303)

    @app.post("/team/trusted/{sender_id}/delete")
    @app.post("/app/trusted/{sender_id}/delete")
    def team_trusted_delete(request: Request, sender_id: int, csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        try:
            row = team.remove_trusted_sender(actor, sender_id)
        except TeamError as exc:
            return RedirectResponse("/team/suppliers?err=" + quote_plus(str(exc)), status_code=303)
        _audit(actor, "sender.untrusted", row.get("email") or row.get("domain") or ("sender #%s" % sender_id),
               {"email": row.get("email", ""), "domain": row.get("domain", "")}, request)
        return RedirectResponse("/team/suppliers?msg=" + quote_plus("Trusted sender removed."), status_code=303)

    @app.get("/suppliers", response_class=HTMLResponse)
    def suppliers_page(request: Request):
        actor = _team_actor(request)
        if actor:
            return RedirectResponse("/team/suppliers", status_code=303)
        return templates.TemplateResponse(request, "suppliers.html", _ctx(request, signed_out=True))

    @app.post("/suppliers/add")
    def supplier_add(request: Request, name: str = Form(...), domain: str = Form(""), email: str = Form(""),
                     bank: str = Form(""), account: str = Form(""), phone: str = Form(""), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team?err=" + quote_plus("Sign in to your workspace to save suppliers."), status_code=303)
        org_id = actor["org_id"]
        try:
            team.require_write(actor)
        except TeamError as exc:
            return RedirectResponse("/team/suppliers?msg=" + quote_plus(str(exc)), status_code=303)
        name = name.strip()
        email = email.strip()
        if not name:
            return RedirectResponse("/team/suppliers?msg=" + quote_plus("Type the supplier name."), status_code=303)
        if not email:
            return RedirectResponse("/team/suppliers?msg=" + quote_plus("Contact email is required. Hold checks emails against it."), status_code=303)
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
            return RedirectResponse("/team/suppliers?msg=" + quote_plus("Enter a valid contact email, like accounts@supplier.com."), status_code=303)
        if len(hold.suppliers(org_id)) >= team.usage(org_id)["suppliers_limit"]:
            return RedirectResponse("/limits", status_code=303)
        sup = hold.add_supplier(name, domain, email, bank, account, phone, org_id=org_id)
        _audit(actor, "supplier.created", name, {"domain": domain, "bank_saved": bool(bank or account), "supplier_id": sup.get("id")}, request)
        return RedirectResponse("/team/suppliers?msg=" + quote_plus("Supplier saved successfully."), status_code=303)

    @app.post("/suppliers/{supplier_id}/delete")
    def supplier_delete(request: Request, supplier_id: int, csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team?err=" + quote_plus("Sign in to your workspace to remove suppliers."), status_code=303)
        try:
            team.require_write(actor)
        except TeamError as exc:
            return RedirectResponse("/team/suppliers?msg=" + quote_plus(str(exc)), status_code=303)
        removed = hold.supplier(supplier_id, actor["org_id"])
        team.backup_create(actor["org_id"], actor, "Before supplier removal", auto=True)
        hold.delete_supplier(supplier_id, org_id=actor["org_id"])
        _audit(actor, "supplier.removed", (removed or {}).get("name", "supplier #%s" % supplier_id), {"supplier_id": supplier_id}, request)
        return RedirectResponse("/team/suppliers?msg=" + quote_plus("Supplier removed successfully."), status_code=303)

    @app.get("/suppliers/{supplier_id}/call-sheet.pdf")
    def supplier_call_sheet(request: Request, supplier_id: int, case_id: str = ""):
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team?err=" + quote_plus("Sign in to your workspace to open call sheets."), status_code=303)
        s = hold.supplier(supplier_id, actor["org_id"])
        if not s:
            raise HTTPException(404, "Supplier not found")
        _audit(actor, "evidence.exported", "%s call sheet" % s.get("name", supplier_id), {"format": "call-sheet", "supplier_id": supplier_id}, request)
        pdf = build_call_sheet(s, hold.calls(supplier_id), case_id)
        return Response(pdf, media_type="application/pdf", headers={
            "content-disposition": 'inline; filename="call-sheet-%s.pdf"' % supplier_id,
            **SECURITY_HEADERS,
        })

    @app.post("/suppliers/{supplier_id}/call-log")
    def supplier_call_log(request: Request, supplier_id: int, outcome: str = Form(""), notes: str = Form(""), case_id: str = Form(""), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team?err=" + quote_plus("Sign in to your workspace to log calls."), status_code=303)
        try:
            team.require_write(actor)
        except TeamError as exc:
            return RedirectResponse("/team/suppliers?msg=" + quote_plus(str(exc)), status_code=303)
        if not hold.supplier(supplier_id, actor["org_id"]):
            raise HTTPException(404, "Supplier not found")
        if outcome not in OUTCOMES:
            return RedirectResponse("/team/suppliers?msg=" + quote_plus("Choose a call outcome."), status_code=303)
        sup_row = hold.supplier(supplier_id, actor["org_id"])
        hold.log_call(supplier_id, outcome, notes, case_id)
        _audit(actor, "supplier.call_logged", (sup_row or {}).get("name", "supplier #%s" % supplier_id), {"outcome": outcome, "has_case": bool(case_id)}, request)
        return RedirectResponse("/team/suppliers?msg=" + quote_plus("Call logged successfully.") + "#supplier-%s" % supplier_id, status_code=303)

    # ------------------------------------------------------------ team workspace
    TEAM_COOKIE = "hold_team_session"

    def _set_team_cookie(resp, user, request: Request):
        resp.set_cookie(TEAM_COOKIE, team.session_token(user), httponly=True, samesite="lax",
                        secure=request.url.scheme == "https", max_age=7 * 86400, path="/")
        return resp

    def _set_pending(resp, user, step: str, request: Request):
        resp.set_cookie("hold_team_mfa", team.pending_token(user, step), httponly=True, samesite="lax",
                        secure=request.url.scheme == "https", max_age=600, path="/")
        return resp

    @app.get("/team", response_class=HTMLResponse)
    @app.head("/team", response_class=HTMLResponse)
    @app.get("/app", response_class=HTMLResponse)
    @app.head("/app", response_class=HTMLResponse)
    def team_home(request: Request, msg: str = "", err: str = "", plan: str = "", page: int = 1):
        actor = _team_actor(request)
        if actor:
            size = 10
            total_cases = hold.cases_count(actor["org_id"])
            pages = max(1, (total_cases + size - 1) // size)
            try:
                page = int(page or 1)
            except (TypeError, ValueError):
                page = 1
            page = max(1, min(page, pages))
            cases = hold.cases(size, actor["org_id"], (page - 1) * size)
            return templates.TemplateResponse(request, "team_dashboard.html",
                                              _team_ctx(request, actor, cases=cases, page=page, pages=pages,
                                                        total_cases=total_cases, msg=msg, err=err))
        plan_note = ""
        if plan in ("team", "bank"):
            plan_note = "Create a free workspace first. Need a higher daily limit? Use the Email me link on the site."
        return templates.TemplateResponse(request, "team_login.html",
                                          _ctx(request, msg=msg, err=err, plan_note=plan_note))

    @app.post("/team/signup")
    @app.post("/app/signup")
    def team_signup(request: Request, org_name: str = Form(""), name: str = Form(""), email: str = Form(""),
                    password: str = Form(""), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        try:
            org, user = team.create_org(org_name, name, email, password)
        except TeamError as exc:
            return templates.TemplateResponse(request, "team_login.html",
                                              _ctx(request, msg="", err=str(exc), plan_note=""), status_code=exc.status)
        note = ""
        try:
            welcome = mailer.send_welcome_email(org, user)
            mailer.send_signup_notice(org, user)
            if welcome.get("sent"):
                note = " Check your email for the welcome message."
        except Exception:
            pass
        team.log_event(org["id"], user, "org.created", org["name"], {"plan": "free"}, _client_ip(request))
        if mfa_required():
            resp = RedirectResponse("/team/mfa/setup", status_code=303)
            return _set_pending(resp, user, "setup", request)
        resp = RedirectResponse("/team?msg=" + quote_plus("Workspace created. Add a watch or check an email." + note), status_code=303)
        return _set_team_cookie(resp, user, request)

    @app.post("/team/login")
    @app.post("/app/login")
    def team_login(request: Request, email: str = Form(""), password: str = Form(""), csrf_token: str = Form(""),
                   next: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        key = (email or "").strip().lower()[:200]
        if team.login_blocked(key):
            return templates.TemplateResponse(request, "team_login.html",
                                              _ctx(request, msg="", err="Too many tries. Wait 10 minutes and try again.", plan_note=""), status_code=429)
        user = team.auth(email[:200], (password or "")[:300])
        if not user:
            team.note_login_fail(key, _client_ip(request))
            return templates.TemplateResponse(request, "team_login.html",
                                              _ctx(request, msg="", err="Wrong email or password.", plan_note=""), status_code=401)
        team.clear_login_fails(key)
        lagos_hour = (time.gmtime().tm_hour + 1) % 24
        outside = lagos_hour >= 22 or lagos_hour < 6
        team.log_event(user["org_id"], user, "auth.login", user["email"], {"outside_hours": outside}, _client_ip(request))
        if mfa_required():
            step = "code" if user.get("mfa") else "setup"
            target = "/team/mfa" if step == "code" else "/team/mfa/setup"
            resp = RedirectResponse(target, status_code=303)
            return _set_pending(resp, user, step, request)
        target = "/team"
        if next in ("/ios", "/team/watches", "/team/audit"):
            target = next
        resp = RedirectResponse(target + "?msg=" + quote_plus("Signed in successfully."), status_code=303)
        return _set_team_cookie(resp, user, request)

    @app.get("/team/mfa/setup", response_class=HTMLResponse)
    @app.get("/app/mfa/setup", response_class=HTMLResponse)
    def mfa_setup_page(request: Request, err: str = ""):
        user = team.user_from_pending(request.cookies.get("hold_team_mfa", ""), "setup")
        if not user:
            return RedirectResponse("/team", status_code=303)
        if team.mfa_on(user["id"]):
            return RedirectResponse("/team/mfa", status_code=303)
        try:
            setup = team.mfa_setup(user)
        except TeamError as exc:
            return templates.TemplateResponse(request, "team_mfa.html",
                                              _ctx(request, setup=True, codes=None, err=str(exc), secret_grouped="", otpauth=""),
                                              status_code=exc.status)
        return templates.TemplateResponse(request, "team_mfa.html",
                                          _ctx(request, setup=True, codes=None, err=err, **setup))

    @app.post("/team/mfa/setup")
    @app.post("/app/mfa/setup")
    def mfa_setup_post(request: Request, code: str = Form(""), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        user = team.user_from_pending(request.cookies.get("hold_team_mfa", ""), "setup")
        if not user:
            return RedirectResponse("/team", status_code=303)
        try:
            codes = team.mfa_enable(user, code)
        except TeamError as exc:
            setup = {}
            try:
                setup = team.mfa_setup(user)
            except TeamError:
                setup = {"secret_grouped": "", "otpauth": ""}
            return templates.TemplateResponse(request, "team_mfa.html",
                                              _ctx(request, setup=True, codes=None, err=str(exc), **setup),
                                              status_code=exc.status)
        resp = templates.TemplateResponse(request, "team_mfa.html",
                                          _ctx(request, setup=False, codes=codes, err="", secret_grouped="", otpauth=""))
        _set_team_cookie(resp, user, request)
        resp.delete_cookie("hold_team_mfa", path="/")
        return resp

    @app.get("/team/mfa", response_class=HTMLResponse)
    @app.get("/app/mfa", response_class=HTMLResponse)
    def mfa_code_page(request: Request, err: str = ""):
        user = team.user_from_pending(request.cookies.get("hold_team_mfa", ""), "code")
        if not user:
            return RedirectResponse("/team", status_code=303)
        return templates.TemplateResponse(request, "team_mfa.html",
                                          _ctx(request, setup=False, codes=None, err=err, secret_grouped="", otpauth=""))

    @app.post("/team/mfa")
    @app.post("/app/mfa")
    def mfa_code_post(request: Request, code: str = Form(""), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        user = team.user_from_pending(request.cookies.get("hold_team_mfa", ""), "code")
        if not user:
            return RedirectResponse("/team", status_code=303)
        try:
            team.mfa_verify(user, code)
        except TeamError as exc:
            return templates.TemplateResponse(request, "team_mfa.html",
                                              _ctx(request, setup=False, codes=None, err=str(exc), secret_grouped="", otpauth=""),
                                              status_code=exc.status)
        resp = RedirectResponse("/team?msg=" + quote_plus("Signed in successfully."), status_code=303)
        _set_team_cookie(resp, user, request)
        resp.delete_cookie("hold_team_mfa", path="/")
        return resp

    @app.post("/team/logout")
    @app.post("/app/logout")
    def team_logout(request: Request, csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        _audit(_team_actor(request), "auth.logout", "", {}, request)
        resp = RedirectResponse("/team?msg=" + quote_plus("Signed out successfully."), status_code=303)
        resp.delete_cookie(TEAM_COOKIE, path="/")
        return resp

    @app.post("/team/check")
    @app.post("/app/check")
    async def team_check(request: Request, file: UploadFile | None = File(None), password: str = Form(""), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        try:
            team.require_write(actor)
        except TeamError as exc:
            return RedirectResponse("/team?err=" + quote_plus(str(exc)), status_code=303)
        data = b""
        name = ""
        if file is not None and file.filename:
            data = await file.read(MAX_BYTES + 1)
            name = file.filename
        if not data:
            return RedirectResponse("/team?err=" + quote_plus("Choose an email file to check."), status_code=303)
        if len(data) > MAX_BYTES:
            return RedirectResponse("/team?err=" + quote_plus("That file is too big. Keep it under 2 MB."), status_code=303)
        if b"From:" not in data[:20000] and b"from:" not in data[:20000]:
            return RedirectResponse("/team?err=" + quote_plus("That does not look like a full email with headers. Download the original .eml."), status_code=303)
        try:
            team.consume_check(actor["org_id"])
        except TeamError as exc:
            return RedirectResponse("/team?err=" + quote_plus(str(exc)), status_code=303)
        report = hold.check(data, name, org_id=actor["org_id"], subject="", password=password)
        if report["verdict"] in ("HOLD", "CHECK"):
            subject = (report.get("email") or {}).get("subject", "") or "(no subject)"
            sender = (report.get("email") or {}).get("from_addr", "") or "unknown sender"
            team.add_alert(actor["org_id"], report["case_id"], "check", report["verdict"],
                           "%s email: %s" % (report["verdict"], subject[:180]),
                           "%s — from %s. Score %s. Case %s." % (subject, sender, report["score"], report["case_id"]))
        return RedirectResponse("/case/" + report["case_id"], status_code=303)

    @app.get("/message", response_class=HTMLResponse)
    @app.head("/message", response_class=HTMLResponse)
    def message_page(request: Request):
        return templates.TemplateResponse(request, "message.html", _ctx(request, result=None, text="", kind="sms", phone=""))

    @app.post("/message", response_class=HTMLResponse)
    def message_check(request: Request, text: str = Form(""), kind: str = Form("sms"), phone: str = Form(""), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        result = analyze_message(text, kind=kind, phone=phone)
        return templates.TemplateResponse(request, "message.html", _ctx(request, result=result, text=text[:8000], kind=kind, phone=phone[:40]))

    @app.get("/domain", response_class=HTMLResponse)
    @app.head("/domain", response_class=HTMLResponse)
    def domain_page(request: Request, domain: str = ""):
        return templates.TemplateResponse(request, "domain.html",
                                          _ctx(request, result=None, domain=(domain or "")[:253], selector=""))

    @app.post("/domain", response_class=HTMLResponse)
    def domain_check_page(request: Request, domain: str = Form(""), selector: str = Form(""), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        result = domaincheck.check_domain(domain, selector)
        return templates.TemplateResponse(request, "domain.html",
                                          _ctx(request, result=result, domain=(domain or "")[:253], selector=(selector or "")[:80]))

    @app.get("/domain/report.pdf")
    def domain_report_pdf(request: Request, domain: str = "", selector: str = ""):
        result = domaincheck.check_domain(domain, selector)
        if not result.get("ok"):
            raise HTTPException(400, result.get("error") or "Enter a domain name.")
        buf = BytesIO()
        build_domain_pdf(result, buf)
        name = "hold-domain-%s.pdf" % result["domain"].replace(".", "-")
        return Response(content=buf.getvalue(), media_type="application/pdf",
                        headers={"Content-Disposition": 'attachment; filename="%s"' % name})

    @app.get("/limits", response_class=HTMLResponse)
    @app.head("/limits", response_class=HTMLResponse)
    def limits_page(request: Request, err: str = "", msg: str = ""):
        actor = _team_actor(request)
        return templates.TemplateResponse(request, "limits.html",
                                          _team_ctx(request, actor, tab="", err=err, msg=msg, offers=OFFERS, quote=QUOTE) if actor else _ctx(request, tab="", err=err, msg=msg, offers=OFFERS, quote=QUOTE))

    @app.get("/agreement", response_class=HTMLResponse)
    @app.head("/agreement", response_class=HTMLResponse)
    def agreement_page(request: Request):
        return templates.TemplateResponse(request, "agreement.html", _ctx(request))

    @app.post("/invoice")
    def invoice_download(request: Request, org_name: str = Form(""), email: str = Form(""), plan: str = Form(""),
                         csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        offer = offer_by_id(plan)
        org_name = (org_name or "").strip()
        email = (email or "").strip()
        if not offer or not org_name or "@" not in email:
            return RedirectResponse("/limits?err=" + quote_plus("Type the organisation, a real email, and choose Desk or Finance."), status_code=303)
        issued = time.strftime("%Y-%m-%d", time.gmtime())
        due = time.strftime("%Y-%m-%d", time.gmtime(time.time() + 14 * 86400))
        number = "HOLD-" + time.strftime("%Y%m%d", time.gmtime()) + "-" + secrets.token_hex(2).upper()
        pdf = invoice_pdf(number, issued, due, org_name, email, offer)
        filename = "hold-invoice-%s.pdf" % number
        return Response(content=pdf, media_type="application/pdf",
                        headers={"Content-Disposition": 'attachment; filename="%s"' % filename})

    @app.get("/pricing")
    def pricing_moved():
        return RedirectResponse("/limits", status_code=303)

    @app.get("/team/watches", response_class=HTMLResponse)
    @app.get("/app/watches", response_class=HTMLResponse)
    def team_watches_page(request: Request, msg: str = "", err: str = "", page: int = 1):
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        all_watchers = team.watchers(actor["org_id"])
        for w in all_watchers:
            w["kind_label"] = WATCH_KIND_LABELS.get(w.get("kind") or "", (w.get("kind") or "Watch").replace("_", " ").capitalize())
            w["status_label"] = WATCH_STATUS_LABELS.get(w.get("last_status") or "", w.get("last_status") or "")
            if w.get("last_message"):
                w["last_message_display"] = _clean_watch_message(w.get("last_message") or "")
        watchers, page, pages, total_watches = _paginate(all_watchers, page)
        return templates.TemplateResponse(request, "team_watches.html",
                                          _team_ctx(request, actor, watchers=watchers, msg=msg, err=err,
                                                    page=page, pages=pages, total_watches=total_watches))

    @app.post("/team/watches/domain")
    @app.post("/app/watches/domain")
    def team_watch_domain(request: Request, label: str = Form(""), domain: str = Form(""), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        try:
            made = team.add_domain_watch(actor, label, domain)
        except TeamError as exc:
            return RedirectResponse("/team/watches?err=" + quote_plus(str(exc)), status_code=303)
        _audit(actor, "watch.created", made.get("label", domain), {"kind": "domain", "watch_id": made.get("id")}, request)
        return RedirectResponse("/team/watches?msg=" + quote_plus("Domain watch added successfully."), status_code=303)

    @app.post("/team/watches/mailbox")
    @app.post("/app/watches/mailbox")
    def team_watch_mailbox(request: Request, label: str = Form(""), host: str = Form(""), port: str = Form("993"),
                           username: str = Form(""), password: str = Form(""), scope: str = Form("all"),
                           csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        try:
            made = team.add_mailbox_watch(actor, label, host, int(port or 993), username, password, scope=scope)
        except ValueError:
            return RedirectResponse("/team/watches?err=" + quote_plus("Use port 993 for secure IMAP, or 143."), status_code=303)
        except TeamError as exc:
            return RedirectResponse("/team/watches?err=" + quote_plus(str(exc)), status_code=303)
        _audit(actor, "watch.created", made.get("label", username), {"kind": "mailbox", "watch_id": made.get("id")}, request)
        return RedirectResponse("/team/watches?msg=" + quote_plus("Mailbox watch added. Run it now or wait for the next scan."), status_code=303)

    @app.post("/team/watches/microsoft")
    @app.post("/app/watches/microsoft")
    def team_watch_microsoft(request: Request, label: str = Form(""), mailbox: str = Form(""),
                             tenant_id: str = Form(""), client_id: str = Form(""),
                             client_secret: str = Form(""), scope: str = Form("unread"),
                             signin: str = Form(""), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        try:
            made = team.add_microsoft_watch(actor, label, tenant_id, client_id, client_secret, mailbox, scope=scope)
            if signin:
                team.add_signin_watch(actor, "microsoft", {"tenant_id": tenant_id, "client_id": client_id, "client_secret": client_secret},
                                      label=(label or mailbox) + " sign-ins")
        except TeamError as exc:
            return RedirectResponse("/team/watches?err=" + quote_plus(str(exc)), status_code=303)
        _audit(actor, "watch.created", made.get("label", mailbox), {"kind": "microsoft", "watch_id": made.get("id"), "signin": bool(signin)}, request)
        note = "Microsoft 365 watch added." + (" Sign-in watch added too." if signin else "") + " Run it now or wait for the next scan."
        return RedirectResponse("/team/watches?msg=" + quote_plus(note), status_code=303)

    @app.post("/team/watches/workspace")
    @app.post("/app/watches/workspace")
    def team_watch_workspace(request: Request, label: str = Form(""), mailbox: str = Form(""),
                             admin_email: str = Form(""), service_account: str = Form(""),
                             scope: str = Form("unread"), signin: str = Form(""), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        try:
            made = team.add_workspace_watch(actor, label, service_account, admin_email, mailbox, scope=scope)
            if signin:
                try:
                    acct = json.loads(service_account)
                except Exception:
                    acct = {}
                team.add_signin_watch(actor, "workspace", {"client_email": str(acct.get("client_email") or ""),
                                                            "private_key": str(acct.get("private_key") or ""),
                                                            "admin_email": admin_email}, label=(label or mailbox) + " sign-ins")
        except TeamError as exc:
            return RedirectResponse("/team/watches?err=" + quote_plus(str(exc)), status_code=303)
        _audit(actor, "watch.created", made.get("label", mailbox), {"kind": "workspace", "watch_id": made.get("id"), "signin": bool(signin)}, request)
        note = "Google Workspace watch added." + (" Sign-in watch added too." if signin else "") + " Run it now or wait for the next scan."
        return RedirectResponse("/team/watches?msg=" + quote_plus(note), status_code=303)

    @app.post("/team/watches/{watch_id}/run")
    @app.post("/app/watches/{watch_id}/run")
    def team_watch_run(request: Request, watch_id: int, csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        try:
            team.require_write(actor)
        except TeamError as exc:
            return RedirectResponse("/team/watches?err=" + quote_plus(str(exc)), status_code=303)
        results = team.run_watches(hold, online=hold.online, watch_id=watch_id, org_id=actor["org_id"])
        if not results:
            return RedirectResponse("/team/watches?err=" + quote_plus("Watch not found."), status_code=303)
        r = results[0]
        if not r.get("ok"):
            return RedirectResponse("/team/watches?err=" + quote_plus("Watch error: " + str(r.get("error", "unknown"))), status_code=303)
        _audit(actor, "watch.run", "watch #%s" % watch_id, {"kind": r.get("kind", ""), "alerts": r.get("alerts", 0)}, request)
        if r.get("kind") == "domain":
            msg = "Watch ran: %d variants checked, %d new lookalike(s)." % (r.get("checked", 0), r.get("new_domains", 0))
        else:
            msg = "Watch ran: %d mail checked, %d alert(s)." % (r.get("checked", 0), r.get("alerts", 0))
            if r.get("older_left"):
                msg += " %d older mail left." % r["older_left"]
            if r.get("limited"):
                msg += " Daily check limit reached; remaining mail waits."
        return RedirectResponse("/team/watches?msg=" + quote_plus(msg), status_code=303)


    @app.get("/team/watches/{watch_id}/mail", response_class=HTMLResponse)
    @app.get("/app/watches/{watch_id}/mail", response_class=HTMLResponse)
    def team_watch_mail_page(request: Request, watch_id: int, msg: str = "", err: str = "", case: str = "",
                             page: int = 1, q: str = ""):
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        watch = team.watch_raw(watch_id, actor["org_id"])
        if not watch or watch.get("kind") != "mailbox":
            return RedirectResponse("/team/watches?err=" + quote_plus("Mailbox watch not found."), status_code=303)
        cfg = {k: v for k, v in (watch.get("config_data") or {}).items() if k != "password"}
        safe_watch = {"id": int(watch["id"]), "label": watch.get("label", ""), "config": cfg}
        q = (q or "").strip()[:100]
        requested_page = page
        messages, total_messages, pages = [], 0, 1
        if not err:
            try:
                found = browse_mailbox_page(watch, page=requested_page, per_page=20, q=q)
                messages = found["messages"]
                total_messages = found["total"]
                pages = found["pages"]
                page = found["page"]
            except TeamError as exc:
                err = "Could not open the inbox. " + str(exc)
            except Exception as exc:
                err = "Could not open the inbox. " + friendly_imap_error(exc, (watch.get("config_data") or {}).get("host", ""))
        flash_title = flash_kind = flash_report_url = flash_pdf_url = ""
        flash_autoclose = False
        if case:
            report = hold.case(case)
            if report and hold.case_org(case) == actor["org_id"]:
                verdict = report.get("verdict", "")
                flash_title = "Hold result: " + (verdict or "OK")
                flash_kind = "ok" if verdict == "OK" else ("warn" if verdict == "CHECK" else "err")
                flash_report_url = "/case/" + case
                flash_pdf_url = "/case/" + case + "/evidence.pdf"
                flash_autoclose = True
                msg = _check_result_text(report)
        return templates.TemplateResponse(request, "team_watch_mail.html",
                                          _team_ctx(request, actor, watch=safe_watch, messages=messages,
                                                    total_messages=total_messages, page=page, pages=pages, q=q,
                                                    msg=msg, err=err, case=case,
                                                    flash_title=flash_title, flash_kind=flash_kind,
                                                    flash_report_url=flash_report_url, flash_pdf_url=flash_pdf_url,
                                                    flash_autoclose=flash_autoclose))

    @app.post("/team/watches/{watch_id}/mail/check")
    @app.post("/app/watches/{watch_id}/mail/check")
    def team_watch_mail_check(request: Request, watch_id: int, uid: str = Form(""), page: int = Form(1),
                              q: str = Form(""), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        back = "/team/watches/%s/mail" % watch_id
        back_params = []
        if int(page or 1) > 1:
            back_params.append("page=%d" % int(page))
        if (q or "").strip():
            back_params.append("q=" + quote_plus((q or "").strip()[:100]))
        if back_params:
            back += "?" + "&".join(back_params)
        back_sep = "&" if "?" in back else "?"
        try:
            team.require_write(actor)
        except TeamError as exc:
            return RedirectResponse(back + back_sep + "err=" + quote_plus(str(exc)), status_code=303)
        watch = team.watch_raw(watch_id, actor["org_id"])
        if not watch or watch.get("kind") != "mailbox":
            return RedirectResponse("/team/watches?err=" + quote_plus("Mailbox watch not found."), status_code=303)
        try:
            target_uid = int(uid)
        except (TypeError, ValueError):
            return RedirectResponse(back + back_sep + "err=" + quote_plus("Choose a mail from the list."), status_code=303)
        org = team.get_org(actor["org_id"])
        try:
            report = check_mailbox_uid(hold, team, org, watch, target_uid)
        except TeamError as exc:
            return RedirectResponse(back + back_sep + "err=" + quote_plus(str(exc)), status_code=303)
        except Exception as exc:
            return RedirectResponse(back + back_sep + "err=" + quote_plus("Check failed: " + str(exc)[:140]), status_code=303)
        _audit(actor, "watch.mail_check", "watch #%s" % watch_id,
               {"uid": target_uid, "verdict": report.get("verdict", ""), "case_id": report.get("case_id", "")}, request)
        verdict = report.get("verdict", "")
        subject = (report.get("email", {}) or {}).get("subject", "") or "(no subject)"
        msg = "%s: %s. Score %s." % (verdict, subject[:120], report.get("score"))
        loc = back + back_sep + "msg=" + quote_plus(msg)
        if report.get("case_id"):
            loc += "&case=" + quote_plus(str(report["case_id"]))
        return RedirectResponse(loc, status_code=303)

    @app.post("/team/watches/{watch_id}/delete")
    @app.post("/app/watches/{watch_id}/delete")
    def team_watch_delete(request: Request, watch_id: int, csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        watch = team.watch_raw(watch_id, actor["org_id"])
        team.backup_create(actor["org_id"], actor, "Before watch removal", auto=True)
        try:
            team.delete_watch(actor, watch_id)
        except TeamError as exc:
            return RedirectResponse("/team/watches?err=" + quote_plus(str(exc)), status_code=303)
        _audit(actor, "watch.removed", (watch or {}).get("label", "watch #%s" % watch_id), {"watch_id": watch_id, "kind": (watch or {}).get("kind", "")}, request)
        return RedirectResponse("/team/watches?msg=" + quote_plus("Watch removed successfully."), status_code=303)

    @app.get("/team/alerts", response_class=HTMLResponse)
    @app.get("/app/alerts", response_class=HTMLResponse)
    def team_alerts_page(request: Request, msg: str = "", err: str = "", page: int = 1, view: str = "all"):
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        view = (view or "all").strip().lower()
        if view not in ("all", "unread", "archived", "deleted"):
            view = "all"
        size = 10
        counts = team.alert_counts(actor["org_id"])
        total = counts.get(view, 0)
        pages = max(1, (total + size - 1) // size)
        page = max(1, min(int(page or 1), pages))
        alerts = team.alerts(actor["org_id"], size, (page - 1) * size, view=view)
        return templates.TemplateResponse(request, "team_alerts.html",
                                          _team_ctx(request, actor, alerts=alerts, msg=msg, err=err,
                                                    page=page, pages=pages, total_alerts=total, view=view,
                                                    alert_counts=counts))

    @app.post("/team/alerts/read")
    @app.post("/app/alerts/read")
    def team_alerts_read(request: Request, alert_id: str = Form(""), page: int = Form(1),
                         view: str = Form("all"), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        view = (view or "all").strip().lower()
        if view not in ("all", "unread", "archived", "deleted"):
            view = "all"
        unread_before = team.unread_alerts(actor["org_id"])
        try:
            changed = team.mark_alerts_read(actor, int(alert_id) if alert_id.strip() else None)
        except (TeamError, ValueError) as exc:
            if request.headers.get("x-requested-with") == "fetch":
                return JSONResponse({"ok": False, "error": str(exc)}, status_code=400, headers=SECURITY_HEADERS)
            return RedirectResponse("/team/alerts?err=" + quote_plus(str(exc)), status_code=303)
        if alert_id.strip():
            _audit(actor, "alerts.read", "alert #%s" % alert_id,
                   {"alert_id": int(alert_id), "view": view, "changed": changed}, request)
        else:
            _audit(actor, "alerts.read_all", "all alerts", {"unread_count": unread_before, "changed": changed}, request)
        if request.headers.get("x-requested-with") == "fetch":
            return JSONResponse({"ok": True, "changed": changed, "unread": team.unread_alerts(actor["org_id"])},
                                headers={**SECURITY_HEADERS, "Cache-Control": "no-store"})
        dest = "/team/alerts?msg=" + quote_plus("Alerts marked as read.")
        if view != "all":
            dest += "&view=" + view
        if int(page or 1) > 1:
            dest += "&page=%d" % int(page)
        return RedirectResponse(dest, status_code=303)

    @app.post("/team/alerts/state")
    @app.post("/app/alerts/state")
    def team_alerts_state(request: Request, alert_id: str = Form(""), state: str = Form("archived"),
                          page: int = Form(1), view: str = Form("all"), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        state = (state or "archived").strip().lower()
        if state not in ("archived", "deleted", "restore"):
            state = "archived"
        view = (view or "all").strip().lower()
        if view not in ("all", "unread", "archived", "deleted"):
            view = "all"
        try:
            row = team.set_alert_state(actor, int(alert_id), state)
        except (TeamError, ValueError) as exc:
            return RedirectResponse("/team/alerts?err=" + quote_plus(str(exc)), status_code=303)
        label = {"archived": "Archived", "deleted": "Deleted", "restore": "Restored"}[state]
        _audit(actor, "alerts.%s" % state, "alert #%s" % alert_id,
               {"alert_id": int(alert_id), "title": (row.get("title") or "")[:200], "view": view}, request)
        dest = "/team/alerts?msg=" + quote_plus("Alert %s. No record was removed; it stays in the audit log." % label.lower())
        if view != "all":
            dest += "&view=" + view
        if int(page or 1) > 1:
            dest += "&page=%d" % int(page)
        return RedirectResponse(dest, status_code=303)

    # ------------------------------------------------------- security desk cases
    CASE_STATUSES = ("new", "triaged", "contained", "closed")
    CASE_SEVERITIES = ("critical", "high", "medium", "low")
    CASE_SOURCES = ("mail", "phone", "server", "signin", "network", "agent", "leak", "manual")

    def _case_filters(request: Request) -> dict:
        qp = request.query_params
        status = (qp.get("status", "") or "").strip().lower()
        if status not in ("", "open") + CASE_STATUSES:
            status = ""
        severity = (qp.get("severity", "") or "").strip().lower()
        if severity not in CASE_SEVERITIES:
            severity = ""
        owner = (qp.get("owner", "") or "").strip().lower()[:200]
        source = (qp.get("source", "") or "").strip().lower()
        if source not in CASE_SOURCES:
            source = ""
        q = (qp.get("q", "") or "").strip()[:80]
        return {"status": status, "severity": severity, "owner": owner, "source": source, "q": q}

    def _case_query(filters: dict, **extra) -> str:
        pairs = [(k, v) for k, v in {**filters, **extra}.items() if v not in ("", None)]
        return ("?" + "&".join("%s=%s" % (k, quote_plus(str(v))) for k, v in pairs)) if pairs else ""

    @app.get("/team/cases", response_class=HTMLResponse)
    @app.get("/app/cases", response_class=HTMLResponse)
    def team_cases_page(request: Request, msg: str = "", err: str = "", page: int = 1):
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        filters = _case_filters(request)
        size = 20
        total = team.seccase_count(actor["org_id"], **filters)
        pages = max(1, (total + size - 1) // size)
        page = max(1, min(int(page or 1), pages))
        rows = team.seccase_list(actor["org_id"], size, (page - 1) * size, **filters)
        counts = team.seccase_counts(actor["org_id"])
        pager_base = "/team/cases" + _case_query(filters)
        return templates.TemplateResponse(request, "team_cases.html",
                                          _team_ctx(request, actor, cases=rows, msg=msg, err=err,
                                                    page=page, pages=pages, total_cases_rows=total,
                                                    counts=counts, filters=filters, pager_base=pager_base,
                                                    members=team.members(actor["org_id"]),
                                                    agents=team.agents(actor["org_id"])))

    @app.post("/team/cases/new")
    @app.post("/app/cases/new")
    def team_case_new(request: Request, title: str = Form(""), severity: str = Form("medium"),
                      source: str = Form("manual"), summary: str = Form(""),
                      hosts: str = Form(""), users: str = Form(""), ips: str = Form(""),
                      senders: str = Form(""), domains: str = Form(""), phones: str = Form(""),
                      csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        try:
            team.require_write(actor)
            made = team.seccase_open_or_update(
                actor["org_id"], title, severity, source if source in CASE_SOURCES else "manual",
                {"hosts": hosts, "users": users, "ips": ips, "senders": senders, "domains": domains, "phones": phones},
                summary, {}, actor.get("email", ""), "", 0)
        except TeamError as exc:
            return RedirectResponse("/team/cases?err=" + quote_plus(str(exc)), status_code=303)
        _audit(actor, "case.opened", made["ref"], {"title": title[:160], "severity": made.get("severity", severity), "source": source}, request)
        note = "Case opened and linked to an existing case." if not made.get("created") else "Case opened."
        return RedirectResponse("/team/cases/%s?msg=%s" % (made["ref"], quote_plus(note)), status_code=303)

    @app.get("/team/cases.csv")
    @app.get("/app/cases.csv")
    def team_cases_csv(request: Request):
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        filters = _case_filters(request)
        rows = team.seccase_export(actor["org_id"], **filters)
        buf = io.StringIO()
        cols = ["ref", "title", "severity", "status", "owner", "source", "due_at", "created_at", "updated_at",
                "hosts", "users", "ips", "senders", "domains", "phones"]
        writer = csv.DictWriter(buf, fieldnames=cols)
        writer.writeheader()
        for r in rows:
            writer.writerow(r)
        _audit(actor, "cases.exported", "case list", {"format": "csv", "rows": len(rows), **filters}, request)
        return Response(buf.getvalue(), media_type="text/csv; charset=utf-8", headers={
            "content-disposition": 'attachment; filename="hold-cases.csv"', **SECURITY_HEADERS,
            "Cache-Control": "no-store"})

    @app.get("/team/cases/{ref}", response_class=HTMLResponse)
    @app.get("/app/cases/{ref}", response_class=HTMLResponse)
    def team_case_page(request: Request, ref: str, msg: str = "", err: str = ""):
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        try:
            case = team.seccase_get(actor["org_id"], ref)
        except TeamError as exc:
            raise HTTPException(exc.status, str(exc))
        desk = team.desk_settings(actor["org_id"])
        for ev in case.get("events") or []:
            ev["summary"] = _plain_action_words(ev.get("summary") or "")
        for a in case.get("actions") or []:
            code = a.get("action") or ""
            a["action_label"] = ACTION_NAMES.get(code, code.replace("_", " ").capitalize())
            a["status_label"] = ACTION_STATUS.get(a.get("status") or "", (a.get("status") or "").replace("_", " ").capitalize())
            a["effect"] = ACTION_EFFECT.get(code, "")
        return templates.TemplateResponse(request, "team_case.html",
                                          _team_ctx(request, actor, case=case, msg=msg, err=err,
                                                    members=team.members(actor["org_id"]),
                                                    statuses=CASE_STATUSES, severities=CASE_SEVERITIES,
                                                    desk=desk))

    @app.post("/team/cases/{ref}/update")
    @app.post("/app/cases/{ref}/update")
    def team_case_update(request: Request, ref: str, status: str = Form(""), severity: str = Form(""),
                         owner: str = Form(""), due_at: str = Form(""), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        try:
            team.seccase_update(actor, ref, status=status, severity=severity, owner=owner, due_at=due_at)
        except TeamError as exc:
            return RedirectResponse("/team/cases/%s?err=%s" % (ref, quote_plus(str(exc))), status_code=303)
        _audit(actor, "case.updated", ref, {"status": status, "severity": severity, "owner": owner, "due_at": due_at}, request)
        return RedirectResponse("/team/cases/%s?msg=%s" % (ref, quote_plus("Case updated.")), status_code=303)

    @app.post("/team/cases/{ref}/note")
    @app.post("/app/cases/{ref}/note")
    def team_case_note(request: Request, ref: str, text: str = Form(""), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        try:
            team.seccase_note(actor, ref, text)
        except TeamError as exc:
            return RedirectResponse("/team/cases/%s?err=%s" % (ref, quote_plus(str(exc))), status_code=303)
        _audit(actor, "case.note", ref, {"chars": len(text or "")}, request)
        return RedirectResponse("/team/cases/%s?msg=%s#timeline" % (ref, quote_plus("Note added to the case.")), status_code=303)

    @app.post("/team/cases/{ref}/action")
    @app.post("/app/cases/{ref}/action")
    def team_case_action(request: Request, ref: str, action: str = Form(""), target: str = Form(""),
                         message_id: str = Form(""), mailbox: str = Form(""), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        params = {}
        if message_id.strip():
            params["message_id"] = message_id.strip()[:200]
        if mailbox.strip():
            params["mailbox"] = mailbox.strip()[:200]
        try:
            team.require_write(actor)
            act = team.seccase_add_action(actor, actor["org_id"], ref, action, target, params)
        except TeamError as exc:
            return RedirectResponse("/team/cases/%s?err=%s" % (ref, quote_plus(str(exc))), status_code=303)
        _audit(actor, "case.action_requested", ref, {"action": act.get("action"), "target": target, "action_id": act.get("id"), "status": act.get("status")}, request)
        if act.get("status") == "pending_approval":
            note = "Approval needed. An owner or admin must approve this action."
        elif action in ("quarantine_mail", "block_sender", "disable_account", "revoke_sessions"):
            from .response import execute_action
            done = execute_action(team, actor["org_id"], act)
            _audit(actor, "case.action_result", ref, {"action": action, "action_id": act.get("id"), "status": done.get("status"), "result": (done.get("result") or "")[:200]}, request)
            note = "Action %s. %s" % ("done" if done.get("status") == "done" else "failed", (done.get("result") or "")[:200])
        else:
            note = "Action queued. The Edge host runs it and reports back."
        return RedirectResponse("/team/cases/%s?msg=%s" % (ref, quote_plus(note)), status_code=303)

    @app.post("/team/cases/{ref}/action/{action_id}/approve")
    @app.post("/app/cases/{ref}/action/{action_id}/approve")
    def team_case_action_approve(request: Request, ref: str, action_id: int, csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        try:
            row = team.action_approve(actor, action_id, approve=True)
        except TeamError as exc:
            return RedirectResponse("/team/cases/%s?err=%s" % (ref, quote_plus(str(exc))), status_code=303)
        _audit(actor, "case.action_approved", ref, {"action": row.get("action"), "action_id": action_id, "target": row.get("target")}, request)
        if row.get("action") in ("quarantine_mail", "block_sender", "disable_account", "revoke_sessions"):
            from .response import execute_action
            done = execute_action(team, actor["org_id"], row)
            _audit(actor, "case.action_result", ref, {"action": row.get("action"), "action_id": action_id, "status": done.get("status"), "result": (done.get("result") or "")[:200]}, request)
            note = "Approved. Action %s. %s" % ("done" if done.get("status") == "done" else "failed", (done.get("result") or "")[:200])
        else:
            note = "Approved and queued for Hold Edge."
        return RedirectResponse("/team/cases/%s?msg=%s" % (ref, quote_plus(note)), status_code=303)

    @app.post("/team/cases/{ref}/action/{action_id}/reject")
    @app.post("/app/cases/{ref}/action/{action_id}/reject")
    def team_case_action_reject(request: Request, ref: str, action_id: int, reason: str = Form(""), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        try:
            row = team.action_approve(actor, action_id, approve=False, reason=reason)
        except TeamError as exc:
            return RedirectResponse("/team/cases/%s?err=%s" % (ref, quote_plus(str(exc))), status_code=303)
        _audit(actor, "case.action_rejected", ref, {"action": row.get("action"), "action_id": action_id, "reason": reason[:200]}, request)
        return RedirectResponse("/team/cases/%s?msg=%s" % (ref, quote_plus("Action rejected. Nothing was changed.")), status_code=303)

    @app.post("/team/cases/{ref}/false-positive")
    @app.post("/app/cases/{ref}/false-positive")
    def team_case_fp(request: Request, ref: str, note: str = Form(""), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        try:
            team.seccase_mark_fp(actor, ref, note)
        except TeamError as exc:
            return RedirectResponse("/team/cases/%s?err=%s" % (ref, quote_plus(str(exc))), status_code=303)
        _audit(actor, "case.false_positive", ref, {"note": note[:200]}, request)
        return RedirectResponse("/team/cases/%s?msg=%s" % (ref, quote_plus("Case closed and marked as a false positive.")), status_code=303)

    # ------------------------------------------------------- leaks, vulns, metrics, desk
    @app.get("/team/leaks", response_class=HTMLResponse)
    @app.get("/app/leaks", response_class=HTMLResponse)
    def team_leaks_page(request: Request, msg: str = "", err: str = "", page: int = 1, status: str = ""):
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        status = status if status in ("new", "confirmed", "dismissed") else ""
        size = 20
        total = team.leaks_count(actor["org_id"], status)
        pages = max(1, (total + size - 1) // size)
        page = max(1, min(int(page or 1), pages))
        rows = team.leaks_list(actor["org_id"], size, (page - 1) * size, status)
        counts = team.leaks_counts(actor["org_id"])
        desk = team.desk_settings(actor["org_id"])
        return templates.TemplateResponse(request, "team_leaks.html",
                                          _team_ctx(request, actor, leaks=rows, counts=counts, msg=msg, err=err,
                                                    page=page, pages=pages, total_leaks=total, status=status,
                                                    pager_base="/team/leaks" + (("?status=" + status) if status else ""),
                                                    desk=desk))

    @app.post("/team/leaks/scan")
    @app.post("/app/leaks/scan")
    def team_leaks_scan(request: Request, csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        try:
            team.require_write(actor)
            from .leakwatch import run_leak_scan
            res = run_leak_scan(team, actor["org_id"], hold)
        except TeamError as exc:
            return RedirectResponse("/team/leaks?err=" + quote_plus(str(exc)), status_code=303)
        _audit(actor, "leaks.scanned", "public code", res, request)
        note = "Checked %d terms. %d new hit%s to review." % (res.get("terms", 0), res.get("new", 0), "" if res.get("new") == 1 else "s")
        return RedirectResponse("/team/leaks?msg=" + quote_plus(note), status_code=303)

    @app.post("/team/leaks/{leak_id}/confirm")
    @app.post("/app/leaks/{leak_id}/confirm")
    def team_leak_confirm(request: Request, leak_id: int, csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        try:
            res = team.leak_confirm(actor, leak_id)
        except TeamError as exc:
            return RedirectResponse("/team/leaks?err=" + quote_plus(str(exc)), status_code=303)
        _audit(actor, "leak.confirmed", res["case_ref"], {"leak_id": leak_id}, request)
        return RedirectResponse("/team/cases/%s?msg=%s" % (res["case_ref"], quote_plus("Leak hit confirmed and case opened.")), status_code=303)

    @app.post("/team/leaks/{leak_id}/dismiss")
    @app.post("/app/leaks/{leak_id}/dismiss")
    def team_leak_dismiss(request: Request, leak_id: int, csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        try:
            team.leak_dismiss(actor, leak_id)
        except TeamError as exc:
            return RedirectResponse("/team/leaks?err=" + quote_plus(str(exc)), status_code=303)
        _audit(actor, "leak.dismissed", "leak #%d" % leak_id, {"leak_id": leak_id}, request)
        return RedirectResponse("/team/leaks?msg=" + quote_plus("Hit dismissed. The record stays in the list."), status_code=303)

    @app.get("/team/vulnerabilities", response_class=HTMLResponse)
    @app.get("/app/vulnerabilities", response_class=HTMLResponse)
    def team_vulns_page(request: Request, msg: str = "", err: str = "", page: int = 1, severity: str = "", q: str = ""):
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        severity = severity if severity in CASE_SEVERITIES else ""
        q = (q or "").strip()[:80]
        size = 25
        total = team.vulns_count(actor["org_id"], severity, q)
        pages = max(1, (total + size - 1) // size)
        page = max(1, min(int(page or 1), pages))
        rows = team.vulns_list(actor["org_id"], size, (page - 1) * size, severity, q)
        counts = team.vulns_counts(actor["org_id"])
        pb = "/team/vulnerabilities?" + "&".join("%s=%s" % (k, quote_plus(v)) for k, v in (("severity", severity), ("q", q)) if v)
        return templates.TemplateResponse(request, "team_vulns.html",
                                          _team_ctx(request, actor, vulns=rows, counts=counts, msg=msg, err=err,
                                                    page=page, pages=pages, total_vulns=total, severity=severity, q=q,
                                                    pager_base=pb))

    @app.post("/api/v1/edge/vulnerabilities")
    async def edge_vulns(request: Request):
        org = _edge_org(request)
        if not org:
            return JSONResponse({"detail": "A valid workspace X-API-Key header is needed."}, status_code=401, headers=SECURITY_HEADERS)
        try:
            body = await request.json()
        except Exception:
            body = {}
        rows = body.get("vulnerabilities") if isinstance(body, dict) else None
        if not isinstance(rows, list):
            return JSONResponse({"detail": "Send a vulnerabilities list."}, status_code=422, headers=SECURITY_HEADERS)
        added = team.vulns_upsert(org["id"], rows)
        return JSONResponse({"ok": True, "added": added, "seen": len(rows)}, headers=SECURITY_HEADERS)

    @app.get("/team/metrics", response_class=HTMLResponse)
    @app.get("/app/metrics", response_class=HTMLResponse)
    def team_metrics_page(request: Request, msg: str = "", err: str = ""):
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        m = team.metrics(actor["org_id"])
        return templates.TemplateResponse(request, "team_metrics.html",
                                          _team_ctx(request, actor, m=m, msg=msg, err=err))

    @app.get("/team/desk", response_class=HTMLResponse)
    @app.get("/app/desk", response_class=HTMLResponse)
    def team_desk_page(request: Request, msg: str = "", err: str = ""):
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        desk = team.desk_settings(actor["org_id"])
        return templates.TemplateResponse(request, "team_desk.html",
                                          _team_ctx(request, actor, desk=desk, msg=msg, err=err,
                                                    watchers=team.watchers(actor["org_id"]),
                                                    counts=team.seccase_counts(actor["org_id"])))

    @app.post("/team/desk/save")
    @app.post("/app/desk/save")
    def team_desk_save(request: Request, dry_run: str = Form(""), on_call_email: str = Form(""),
                       escalation_minutes: str = Form("15"), digest_hour: str = Form("8"),
                       leak_terms: str = Form(""), github_token: str = Form(""),
                       csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        try:
            team.desk_update(actor, dry_run=bool(dry_run), on_call_email=on_call_email,
                             escalation_minutes=escalation_minutes, digest_hour=digest_hour,
                             leak_terms=leak_terms, github_token=(github_token.strip() or None))
        except TeamError as exc:
            return RedirectResponse("/team/desk?err=" + quote_plus(str(exc)), status_code=303)
        _audit(actor, "desk.settings", "security desk", {"dry_run": bool(dry_run), "on_call_email": on_call_email,
                                                         "escalation_minutes": escalation_minutes, "digest_hour": digest_hour}, request)
        return RedirectResponse("/team/desk?msg=" + quote_plus("Security desk settings saved."), status_code=303)

    @app.post("/team/desk/digest")
    @app.post("/app/desk/digest")
    def team_desk_digest(request: Request, csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        res = team.digest_run(actor["org_id"])
        _audit(actor, "desk.digest", res["day"], {"delivery": res["delivery"]}, request)
        return RedirectResponse("/team/metrics?msg=" + quote_plus("Digest built for %s. %s" % (res["day"], res["delivery"])), status_code=303)

    @app.post("/team/desk/lookalike")
    @app.post("/app/desk/lookalike")
    def team_desk_lookalike(request: Request, domain: str = Form(""), label: str = Form(""), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        try:
            made = team.add_lookalike_watch(actor, domain, label)
        except TeamError as exc:
            return RedirectResponse("/team/desk?err=" + quote_plus(str(exc)), status_code=303)
        _audit(actor, "watch.created", made.get("label", domain), {"kind": "lookalike", "watch_id": made.get("id")}, request)
        return RedirectResponse("/team/desk?msg=" + quote_plus("Lookalike watch added."), status_code=303)


    # ----------------------------------------------------------- edge sensors
    def _edge_org(request: Request):
        org, _keyrow = team.api_key_org(request.headers.get("x-api-key", ""))
        return org

    @app.post("/api/v1/edge/heartbeat")
    async def edge_heartbeat(request: Request):
        org = _edge_org(request)
        if not org:
            return JSONResponse({"detail": "A valid workspace X-API-Key header is needed."}, status_code=401, headers=SECURITY_HEADERS)
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        try:
            agent = team.agent_heartbeat(org["id"], str(body.get("agent_id", "")), str(body.get("hostname", "")),
                                         str(body.get("os", "")), str(body.get("ip", "")), str(body.get("version", "")))
        except TeamError as exc:
            return JSONResponse({"detail": str(exc)}, status_code=exc.status, headers=SECURITY_HEADERS)
        return JSONResponse({"ok": True, "org_id": org["id"], "agent_id": agent.get("agent_id", ""),
                             "poll_seconds": 30}, headers=SECURITY_HEADERS)

    @app.post("/api/v1/edge/findings")
    async def edge_finding(request: Request):
        org = _edge_org(request)
        if not org:
            return JSONResponse({"detail": "A valid workspace X-API-Key header is needed."}, status_code=401, headers=SECURITY_HEADERS)
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        title = str(body.get("title", "") or "").strip()
        host = str(body.get("hostname", "") or body.get("agent_id", "") or "").strip()
        if not title and not host:
            return JSONResponse({"detail": "Send a finding title and a host name."}, status_code=422, headers=SECURITY_HEADERS)
        level = body.get("level", body.get("severity", 0))
        severity = str(body.get("severity", "") or "").strip().lower()
        if severity not in CASE_SEVERITIES:
            from .team import map_wazuh_level
            severity = map_wazuh_level(level)
        source = str(body.get("source", "server") or "server").strip().lower()
        if source not in CASE_SOURCES:
            source = "server"
        raw_entities = body.get("entities") if isinstance(body.get("entities"), dict) else {}
        ent = {k: list(raw_entities.get(k) or []) if isinstance(raw_entities.get(k), (list, tuple)) else [] for k in ("users", "hosts", "ips", "senders", "domains", "phones")}
        if host:
            ent["hosts"] = list(dict.fromkeys([host] + ent["hosts"]))
        summary = str(body.get("summary", "") or "").strip()
        rule = str(body.get("rule_id", "") or "").strip()
        ext = str(body.get("external_id", "") or body.get("raw_ref", "") or "").strip()[:200]
        occurred = str(body.get("occurred_at", "") or "").strip()[:40]
        full_title = ("%s: %s" % (host, title)) if host and host not in title else title
        if not full_title:
            full_title = "Server finding"
        detail = summary or title
        if rule:
            detail = "%s Rule %s." % (detail, rule)
        if occurred:
            detail = "%s Time %s." % (detail, occurred)
        made = team.seccase_open_or_update(org["id"], full_title, severity, source, ent, detail,
                                           {"rule_id": rule, "raw_ref": body.get("raw_ref", ""), "origin": "edge"},
                                           "edge", ext, 1)
        alerted = False
        if made.get("created") and made.get("severity") in ("critical", "high"):
            team.add_alert(org["id"], "", source, made["severity"], ("Server: " + full_title)[:300],
                           (detail + " Case %s." % made["ref"])[:4000])
            alerted = True
        return JSONResponse({"ok": True, "case_ref": made["ref"], "created": bool(made.get("created")),
                             "duplicate": bool(made.get("duplicate")), "severity": made.get("severity", severity),
                             "alerted": alerted}, headers=SECURITY_HEADERS)

    @app.get("/api/v1/edge/actions")
    def edge_actions(request: Request, target: str = ""):
        org = _edge_org(request)
        if not org:
            return JSONResponse({"detail": "A valid workspace X-API-Key header is needed."}, status_code=401, headers=SECURITY_HEADERS)
        rows = team.actions_pending(org["id"], target)
        return JSONResponse({"actions": [{"id": r["id"], "case_ref": r.get("case_ref", ""), "action": r["action"],
                                           "target": r.get("target", ""), "params": r.get("params_data", {}),
                                           "requested_by": r.get("requested_by", ""), "created_at": r.get("created_at", "")} for r in rows]},
                             headers=SECURITY_HEADERS)

    @app.post("/api/v1/edge/actions/{action_id}/result")
    async def edge_action_result(request: Request, action_id: int):
        org = _edge_org(request)
        if not org:
            return JSONResponse({"detail": "A valid workspace X-API-Key header is needed."}, status_code=401, headers=SECURITY_HEADERS)
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        try:
            row = team.action_result(org["id"], action_id, bool(body.get("ok")), str(body.get("result", "")))
        except TeamError as exc:
            return JSONResponse({"detail": str(exc)}, status_code=exc.status, headers=SECURITY_HEADERS)
        return JSONResponse({"ok": True, "id": row.get("id"), "status": row.get("status")}, headers=SECURITY_HEADERS)

    @app.get("/team/members", response_class=HTMLResponse)
    @app.get("/app/members", response_class=HTMLResponse)
    def team_members_page(request: Request, msg: str = "", err: str = "", page: int = 1):
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        all_members = team.members(actor["org_id"])
        members, page, pages, total_members = _paginate(all_members, page)
        return templates.TemplateResponse(request, "team_members.html",
                                          _team_ctx(request, actor, members=members, msg=msg, err=err,
                                                    page=page, pages=pages, total_members=total_members))

    @app.post("/team/members/add")
    @app.post("/app/members/add")
    def team_member_add(request: Request, email: str = Form(""), name: str = Form(""), role: str = Form("analyst"),
                        password: str = Form(""), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        try:
            made = team.add_member(actor, email, name, role, password)
        except TeamError as exc:
            return RedirectResponse("/team/members?err=" + quote_plus(str(exc)), status_code=303)
        _audit(actor, "member.added", email, {"role": role, "member_id": made.get("id")}, request)
        return RedirectResponse("/team/members?msg=" + quote_plus("Team member added successfully."), status_code=303)

    @app.post("/team/members/{user_id}/remove")
    @app.post("/app/members/{user_id}/remove")
    def team_member_remove(request: Request, user_id: int, csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        target_user = team.user_by_id(user_id)
        team.backup_create(actor["org_id"], actor, "Before member removal", auto=True)
        try:
            team.remove_member(actor, user_id)
        except TeamError as exc:
            return RedirectResponse("/team/members?err=" + quote_plus(str(exc)), status_code=303)
        _audit(actor, "member.removed", (target_user or {}).get("email", "member #%s" % user_id), {"member_id": user_id, "role": (target_user or {}).get("role", "")}, request)
        return RedirectResponse("/team/members?msg=" + quote_plus("Team member removed successfully."), status_code=303)

    @app.get("/team/keys", response_class=HTMLResponse)
    @app.get("/app/keys", response_class=HTMLResponse)
    def team_keys_page(request: Request, msg: str = "", err: str = "", page: int = 1):
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        all_keys = team.list_api_keys(actor["org_id"])
        keys, page, pages, total_keys = _paginate(all_keys, page)
        return templates.TemplateResponse(request, "team_keys.html",
                                          _team_ctx(request, actor, keys=keys, new_key="", msg=msg, err=err,
                                                    page=page, pages=pages, total_keys=total_keys))

    @app.post("/team/keys/create")
    @app.post("/app/keys/create")
    def team_key_create(request: Request, name: str = Form(""), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        try:
            made = team.create_api_key(actor, name)
        except TeamError as exc:
            return RedirectResponse("/team/keys?err=" + quote_plus(str(exc)), status_code=303)
        _audit(actor, "api_key.created", made.get("name", "API key"), {"prefix": made.get("prefix", "")}, request)
        all_keys = team.list_api_keys(actor["org_id"])
        keys, page, pages, total_keys = _paginate(all_keys, 1)
        return templates.TemplateResponse(request, "team_keys.html",
                                          _team_ctx(request, actor, keys=keys, new_key=made["key"],
                                                    msg="API key created. Copy it now.", err="",
                                                    page=page, pages=pages, total_keys=total_keys))

    @app.post("/team/keys/{key_id}/revoke")
    @app.post("/app/keys/{key_id}/revoke")
    def team_key_revoke(request: Request, key_id: int, csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        try:
            team.revoke_api_key(actor, key_id)
        except TeamError as exc:
            return RedirectResponse("/team/keys?err=" + quote_plus(str(exc)), status_code=303)
        _audit(actor, "api_key.revoked", "key #%s" % key_id, {"key_id": key_id}, request)
        return RedirectResponse("/team/keys?msg=" + quote_plus("API key revoked successfully."), status_code=303)

    @app.get("/team/security", response_class=HTMLResponse)
    @app.get("/app/security", response_class=HTMLResponse)
    def team_security_page(request: Request, page: int = 1):
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        from . import sigma_guard, yara_scan
        yeng = yara_scan.engine_info()
        yara_info = {"available": bool(yeng.get("available")), "version": yeng.get("version", ""),
                     "error": yeng.get("error", ""), "rules": yeng.get("rules", [])}
        sdata = sigma_guard.load_rules()
        sigma_info = sigma_guard.engine_info()
        sigma_rules = [{k: r.get(k) for k in ("id", "title", "description", "level", "tags", "falsepositives", "file")}
                       for r in sdata["rules"]]
        size = 15
        total = team.events_count(actor["org_id"])
        pages = max(1, (total + size - 1) // size)
        page = max(1, min(int(page or 1), pages))
        events = team.events(actor["org_id"], size, (page - 1) * size)
        labels = {
            "org.created": "Workspace created", "auth.login": "Signed in", "auth.logout": "Signed out",
            "member.added": "Team member added", "member.removed": "Team member removed",
            "api_key.created": "API key created", "api_key.revoked": "API key revoked",
            "supplier.created": "Supplier saved", "supplier.removed": "Supplier removed",
            "supplier.call_logged": "Supplier call logged", "watch.created": "Watch added",
            "watch.removed": "Watch removed", "watch.run": "Watch run",
            "alerts.read": "Alert marked read", "alerts.read_all": "All alerts marked read",
            "settings.updated": "Alert settings changed", "sender.trusted": "Sender marked legitimate",
            "case.feedback": "Case feedback saved", "evidence.exported": "Case file exported",
        }
        for e in events:
            e["action_label"] = labels.get(e.get("action", ""), e.get("action", "").replace(".", " ").capitalize())
            for mk, mv in list((e.get("meta_data") or {}).items()):
                if isinstance(mv, bool):
                    e["meta_data"][mk] = "yes" if mv else "no"
            e["meta_text"] = describe_meta(e.get("meta_data") or {})
        sigma_alerts = [a for a in team.alerts(actor["org_id"], limit=50) if a.get("kind") == "sigma" and a.get("severity") == "HOLD"]
        return templates.TemplateResponse(request, "team_security.html",
                                          _team_ctx(request, actor, events=events, page=page, pages=pages,
                                                    total_events=total, yara_info=yara_info, sigma_info=sigma_info,
                                                    sigma_rules=sigma_rules, sigma_alerts=sigma_alerts))

    @app.get("/team/settings", response_class=HTMLResponse)
    @app.get("/app/settings", response_class=HTMLResponse)
    def team_settings_page(request: Request, msg: str = "", err: str = ""):
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        backups = team.backup_list(actor["org_id"], 5) if actor.get("role") in ("owner", "admin") else []
        return templates.TemplateResponse(request, "team_settings.html",
                                          _team_ctx(request, actor, msg=msg, err=err, backups=backups))

    @app.post("/team/settings")
    @app.post("/app/settings")
    def team_settings_save(request: Request, webhook_url: str = Form(""), alert_email: str = Form(""),
                           csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        old_org = team.get_org(actor["org_id"]) or {}
        if (old_org.get("webhook_url") or "") != webhook_url.strip() or (old_org.get("alert_email") or "") != alert_email.strip().lower():
            team.backup_create(actor["org_id"], actor, "Before alert settings change", auto=True)
        try:
            team.update_settings(actor, webhook_url, alert_email)
        except TeamError as exc:
            return RedirectResponse("/team/settings?err=" + quote_plus(str(exc)), status_code=303)
        new_org = team.get_org(actor["org_id"]) or {}
        webhook_changed = (old_org.get("webhook_url") or "") != (new_org.get("webhook_url") or "")
        email_changed = (old_org.get("alert_email") or "") != (new_org.get("alert_email") or "")
        _audit(actor, "settings.updated", "alert delivery settings", {
            "webhook_changed": webhook_changed, "alert_email_changed": email_changed,
            "destination_changed": webhook_changed or email_changed,
        }, request)
        return RedirectResponse("/team/settings?msg=" + quote_plus("Settings saved successfully."), status_code=303)

    @app.post("/team/settings/test")
    @app.post("/app/settings/test")
    def team_settings_test(request: Request, csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        try:
            out = team.send_test_alert(actor)
        except TeamError as exc:
            return RedirectResponse("/team/settings?err=" + quote_plus(str(exc)), status_code=303)
        delivery = out.get("delivery") or "saved in the workspace only"
        _audit(actor, "settings.test_alert", "test alert", {"delivery": delivery}, request)
        return RedirectResponse("/team/settings?msg=" + quote_plus("Test alert sent. Delivery: " + delivery + "."), status_code=303)

    @app.get("/team/audit", response_class=HTMLResponse)
    @app.get("/app/audit", response_class=HTMLResponse)
    def team_audit_page(request: Request, page: int = 1, q: str = "", action: str = "", msg: str = "", err: str = ""):
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        if actor.get("role") not in ("owner", "admin"):
            return RedirectResponse("/team?err=" + quote_plus("Only owners and admins can open the audit log."), status_code=303)
        labels = ACTION_LABELS
        action = (action or "").strip()[:40]
        q = (q or "").strip()[:100]
        total = team.events_count(actor["org_id"], action, q)
        size = 20
        pages = max(1, (total + size - 1) // size)
        page = max(1, min(int(page or 1), pages))
        events = team.events(actor["org_id"], size, (page - 1) * size, action, q)
        for e in events:
            e["action_label"] = labels.get(e.get("action", ""), e.get("action", "").replace(".", " ").capitalize())
            for mk, mv in list((e.get("meta_data") or {}).items()):
                if isinstance(mv, bool):
                    e["meta_data"][mk] = "yes" if mv else "no"
            e["meta_text"] = describe_meta(e.get("meta_data") or {})
        backups = team.backup_list(actor["org_id"], 20)
        cats = [("", "All actions"), ("auth.", "Sign in and sign out"), ("member.", "Team members"),
                ("supplier.", "Suppliers and calls"), ("watch.", "Watches"), ("alerts.", "Alerts"),
                ("settings.", "Settings and tests"), ("api_key.", "API keys"), ("evidence.", "Case exports"),
                ("case.", "Cases"), ("cases.", "Case list exports"), ("leak", "Leak Watch"), ("desk.", "Desk setup"),
                ("backup.", "Backups"), ("sender.", "Trusted senders"), ("audit.", "Audit exports")]
        return templates.TemplateResponse(request, "team_audit.html",
                                          _team_ctx(request, actor, events=events, page=page, pages=pages,
                                                    total_events=total, q=q, action=action, cats=cats,
                                                    backups=backups, msg=msg, err=err))

    @app.get("/team/audit.csv")
    def team_audit_csv(request: Request, q: str = "", action: str = ""):
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        if actor.get("role") not in ("owner", "admin"):
            return RedirectResponse("/team?err=" + quote_plus("Only owners and admins can export the audit log."), status_code=303)
        action = (action or "").strip()[:40]
        q = (q or "").strip()[:100]
        rows = team.events(actor["org_id"], 100000, 0, action, q)
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "created_at_utc", "actor_name", "actor_email", "actor_role", "action", "target", "ip", "meta"])
        for e in reversed(rows):
            w.writerow([e.get("id"), e.get("created_at"), e.get("actor_name"), e.get("actor_email"), e.get("actor_role"),
                        e.get("action"), e.get("target"), e.get("ip"), json.dumps(e.get("meta_data") or {}, sort_keys=True)])
        _audit(actor, "audit.exported", "audit CSV", {"rows": len(rows)}, request)
        return Response(buf.getvalue(), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": 'attachment; filename="hold-audit-log.csv"', **SECURITY_HEADERS})

    @app.get("/team/audit.pdf")
    def team_audit_pdf(request: Request, q: str = "", action: str = ""):
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        if actor.get("role") not in ("owner", "admin"):
            return RedirectResponse("/team?err=" + quote_plus("Only owners and admins can export the audit log."), status_code=303)
        action = (action or "").strip()[:40]
        q = (q or "").strip()[:100]
        rows = team.events(actor["org_id"], 100000, 0, action, q)
        for e in rows:
            for mk, mv in list((e.get("meta_data") or {}).items()):
                if isinstance(mv, bool):
                    e["meta_data"][mk] = "yes" if mv else "no"
        cats = {"auth.": "Sign in and sign out", "member.": "Team members", "supplier.": "Suppliers and calls",
                "watch.": "Watches", "alerts.": "Alerts", "settings.": "Settings and tests", "api_key.": "API keys",
                "evidence.": "Case exports", "backup.": "Backups", "sender.": "Trusted senders",
                "audit.": "Audit exports", "case.": "Cases", "cases.": "Case list", "leak": "Leak Watch",
                "desk.": "Desk settings", "death": "Workspace"}
        bits = []
        if action:
            bits.append(cats.get(action, action.rstrip(".").replace("_", " ").capitalize() + " actions"))
        if q:
            bits.append('search "%s"' % q)
        org = team.get_org(actor["org_id"]) or {"id": actor["org_id"], "name": "Workspace"}
        pdf = build_audit_pdf(rows, org, exported_by="%s <%s>" % (actor.get("name") or "User", actor.get("email") or ""),
                              filter_text="; ".join(bits) or "All actions",
                              generated_at=time.strftime("%Y-%m-%d %H:%M", time.gmtime()))
        _audit(actor, "audit.exported", "audit PDF", {"rows": len(rows)}, request)
        return Response(pdf, media_type="application/pdf",
                        headers={"Content-Disposition": 'attachment; filename="hold-audit-log.pdf"', **SECURITY_HEADERS})

    @app.post("/team/backup/create")
    @app.post("/app/backup/create")
    def team_backup_create(request: Request, label: str = Form(""), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        try:
            team.require_manage(actor)
            info = team.backup_create(actor["org_id"], actor, label)
        except TeamError as exc:
            return RedirectResponse("/team/audit?err=" + quote_plus(str(exc)), status_code=303)
        _audit(actor, "backup.created", info.get("label", "Backup"), {"backup_id": info.get("id"), "size": info.get("size", 0)}, request)
        return RedirectResponse("/team/audit?msg=" + quote_plus("Backup created successfully."), status_code=303)

    @app.get("/team/backup/{backup_id}")
    def team_backup_download(request: Request, backup_id: int):
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        if actor.get("role") not in ("owner", "admin"):
            return RedirectResponse("/team?err=" + quote_plus("Only owners and admins can download a workspace backup."), status_code=303)
        try:
            data = team.backup_data(actor["org_id"], backup_id)
        except TeamError as exc:
            return RedirectResponse("/team/audit?err=" + quote_plus(str(exc)), status_code=303)
        meta = next((b for b in team.backup_list(actor["org_id"], 200) if int(b.get("id") or 0) == int(backup_id)), {})
        pdf = build_backup_pdf(data, meta)
        _audit(actor, "backup.downloaded", "backup #%s" % backup_id, {"backup_id": backup_id, "format": "pdf"}, request)
        return Response(pdf, media_type="application/pdf",
                        headers={"Content-Disposition": 'attachment; filename="hold-backup-report-%s.pdf"' % backup_id, **SECURITY_HEADERS})

    @app.post("/team/backup/{backup_id}/restore")
    @app.post("/app/backup/{backup_id}/restore")
    def team_backup_restore(request: Request, backup_id: int, csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        actor = _team_actor(request)
        if not actor:
            return RedirectResponse("/team", status_code=303)
        try:
            info = team.backup_restore(actor["org_id"], backup_id, actor)
        except TeamError as exc:
            return RedirectResponse("/team/audit?err=" + quote_plus(str(exc)), status_code=303)
        _audit(actor, "backup.restored", "backup #%s" % backup_id, {"backup_id": backup_id, **info}, request)
        return RedirectResponse("/team/audit?msg=" + quote_plus("Backup restored successfully."), status_code=303)

    @app.get("/privacy", response_class=HTMLResponse)
    @app.head("/privacy", response_class=HTMLResponse)
    def privacy_page(request: Request):
        return templates.TemplateResponse(request, "privacy.html", _ctx(request))

    @app.get("/vault")
    def vault_home(request: Request):
        return RedirectResponse("/vault/records" if _actor(request) else "/vault/login", status_code=303)

    @app.get("/vault/login", response_class=HTMLResponse)
    @app.head("/vault/login", response_class=HTMLResponse)
    def vault_login_page(request: Request, msg: str = ""):
        n = len(vault.users())
        setup = n == 0 and os.environ.get("HOLD_VAULT_SETUP", "") == "1"
        return templates.TemplateResponse(request, "vault_login.html", _ctx(request, error="", msg=msg, users=n, setup=setup))

    @app.post("/vault/setup")
    def vault_setup(request: Request, email: str = Form(""), name: str = Form(""), password: str = Form(""), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        if len(vault.users()) > 0 or os.environ.get("HOLD_VAULT_SETUP", "") != "1":
            return RedirectResponse("/vault/login", status_code=303)
        try:
            user = vault.create_user(email, name, "admin", password, actor="setup", actor_name=name, ip=_client_ip(request))
        except VaultError as exc:
            return templates.TemplateResponse(request, "vault_login.html", _ctx(request, error=str(exc), users=0, setup=True), status_code=422)
        found = vault.auth(email, password, ip=_client_ip(request))
        resp = RedirectResponse("/vault/records?msg=" + quote_plus("Account created. Signed in successfully."), status_code=303)
        resp.set_cookie("hold_vault_session", _session(found["id"]), httponly=True, samesite="lax",
                        secure=request.url.scheme == "https", max_age=8 * 3600)
        return resp

    @app.post("/vault/login")
    def vault_login(request: Request, email: str = Form(""), password: str = Form(""), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        key = _auth_key(request, email)
        if _auth_blocked(key):
            return templates.TemplateResponse(request, "vault_login.html", _ctx(request, error="Too many tries. Wait 10 minutes and try again.", users=len(vault.users()), setup=False), status_code=429)
        user = vault.auth(email[:200], (password or "")[:300], ip=_client_ip(request))
        if not user:
            _auth_note_fail(key)
            return templates.TemplateResponse(request, "vault_login.html", _ctx(request, error="Wrong email or password.", users=len(vault.users()), setup=False), status_code=401)
        _auth_clear(key)
        resp = RedirectResponse("/vault/records?msg=" + quote_plus("Signed in successfully."), status_code=303)
        resp.set_cookie("hold_vault_session", _session(user["id"]), httponly=True, samesite="lax",
                        secure=request.url.scheme == "https", max_age=8 * 3600)
        return resp

    @app.post("/vault/logout")
    def vault_logout(request: Request, csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        resp = RedirectResponse("/vault/login?msg=" + quote_plus("Signed out successfully."), status_code=303)
        resp.delete_cookie("hold_vault_session")
        return resp

    def _need_user(request: Request):
        actor = _actor(request)
        if not actor:
            return None, RedirectResponse("/vault/login", status_code=303)
        return actor, None

    @app.get("/vault/records", response_class=HTMLResponse)
    def vault_records(request: Request, error: str = "", msg: str = "", page: int = 1):
        actor, redirect = _need_user(request)
        if redirect:
            return redirect
        all_patients = vault.list_patients(actor)
        patients, page, pages, total_patients = _paginate(all_patients, page)
        return templates.TemplateResponse(request, "vault_records.html", _ctx(request, actor=actor, patients=patients, error=error, msg=msg, page=page, pages=pages, total_patients=total_patients))

    @app.get("/vault/records/new", response_class=HTMLResponse)
    def vault_new_page(request: Request, error: str = ""):
        actor, redirect = _need_user(request)
        if redirect:
            return redirect
        return templates.TemplateResponse(request, "vault_record.html", _ctx(request, actor=actor, mode="new", code="", r=None, history=[], error=error))

    @app.post("/vault/records/new")
    async def vault_new(request: Request):
        actor, redirect = _need_user(request)
        if redirect:
            return redirect
        form = await request.form()
        bad = _csrf_fail(request, form.get("csrf_token", ""))
        if bad:
            return bad
        try:
            code = vault.register_patient(actor, _chart_from_form(form), form.get("visit_note", ""), ip=_client_ip(request))
        except VaultError as exc:
            return templates.TemplateResponse(request, "vault_record.html", _ctx(request, actor=actor, mode="new", code="", r=None, history=[], error=str(exc)), status_code=exc.status)
        return RedirectResponse("/vault/records/" + code, status_code=303)

    @app.get("/vault/records/{code}", response_class=HTMLResponse)
    def vault_record_page(request: Request, code: str, error: str = "", msg: str = ""):
        actor, redirect = _need_user(request)
        if redirect:
            return redirect
        ip = _client_ip(request)
        try:
            r = vault.get_patient(actor, code, ip=ip)
            hist = vault.history(actor, code, ip=ip) if actor["role"] != "reception" else []
        except VaultError as exc:
            raise HTTPException(exc.status, str(exc))
        return templates.TemplateResponse(request, "vault_record.html", _ctx(request, actor=actor, mode="view", code=code, r=r, history=hist, error=error, msg=msg))

    @app.post("/vault/records/{code}/clinical")
    async def vault_clinical(request: Request, code: str):
        actor, redirect = _need_user(request)
        if redirect:
            return redirect
        form = await request.form()
        bad = _csrf_fail(request, form.get("csrf_token", ""))
        if bad:
            return bad
        kind = str(form.get("kind", ""))
        try:
            vault.add_clinical(actor, code, kind, dict(form), ip=_client_ip(request))
        except VaultError as exc:
            ip = _client_ip(request)
            r = vault.get_patient(actor, code, ip=ip)
            hist = vault.history(actor, code, ip=ip) if actor["role"] != "reception" else []
            return templates.TemplateResponse(request, "vault_record.html", _ctx(request, actor=actor, mode="view", code=code, r=r, history=hist, error=str(exc), msg=""), status_code=exc.status)
        label = {"visit": "Visit note saved", "result": "Lab result saved", "appointment": "Appointment booked"}.get(kind, "Saved")
        from urllib.parse import quote

        return RedirectResponse("/vault/records/%s?msg=%s" % (code, quote(label + " as a new encrypted version.")), status_code=303)

    @app.post("/vault/records/{code}/version")
    async def vault_version(request: Request, code: str):
        actor, redirect = _need_user(request)
        if redirect:
            return redirect
        form = await request.form()
        bad = _csrf_fail(request, form.get("csrf_token", ""))
        if bad:
            return bad
        try:
            vault.add_version(actor, code, _chart_from_form(form), form.get("visit_note", ""), ip=_client_ip(request))
        except VaultError as exc:
            ip = _client_ip(request)
            r = vault.get_patient(actor, code, ip=ip)
            hist = vault.history(actor, code, ip=ip) if actor["role"] != "reception" else []
            return templates.TemplateResponse(request, "vault_record.html", _ctx(request, actor=actor, mode="view", code=code, r=r, history=hist, error=str(exc)), status_code=exc.status)
        return RedirectResponse("/vault/records/" + code, status_code=303)

    @app.get("/vault/records/{code}/export.pdf")
    def vault_export_pdf(request: Request, code: str):
        actor, redirect = _need_user(request)
        if redirect:
            return redirect
        try:
            out = hold.data_dir / "cases" / ("vault-%s-extract.pdf" % code)
            out.parent.mkdir(parents=True, exist_ok=True)
            vault.export_pdf(actor, code, str(out), ip=_client_ip(request))
        except VaultError as exc:
            raise HTTPException(exc.status, str(exc))
        return FileResponse(str(out), media_type="application/pdf", filename="hold-vault-%s.pdf" % code)

    @app.get("/vault/records/{code}/export.json")
    def vault_export(request: Request, code: str):
        actor, redirect = _need_user(request)
        if redirect:
            return redirect
        try:
            return JSONResponse(vault.export_case(actor, code, ip=_client_ip(request)), headers=SECURITY_HEADERS)
        except VaultError as exc:
            raise HTTPException(exc.status, str(exc))

    @app.get("/vault/audit", response_class=HTMLResponse)
    def vault_audit_page(request: Request, msg: str = "", err: str = "", per_page: str = "20", page: str = "1"):
        actor, redirect = _need_user(request)
        if redirect:
            return redirect
        try:
            size = int(per_page)
        except (TypeError, ValueError):
            size = 20
        if size not in (10, 20, 100, 1000):
            size = 20
        try:
            num = int(page)
        except (TypeError, ValueError):
            num = 1
        try:
            probe = vault.audit_log(actor, limit=1, offset=0)
            total = int(probe.get("total", 0))
            pages = max(1, (total + size - 1) // size)
            num = max(1, min(num, pages))
            log = vault.audit_log(actor, limit=size, offset=(num - 1) * size)
        except VaultError as exc:
            raise HTTPException(exc.status, str(exc))
        log["total"] = total
        return templates.TemplateResponse(request, "vault_audit.html", _ctx(request, actor=actor, log=log, users=vault.users(), backups=vault.backups(), msg=msg, err=err, per_page=size, page=num, pages=pages, sizes=(10, 20, 100, 1000)))

    @app.post("/vault/restore")
    async def vault_restore(request: Request):
        actor, redirect = _need_user(request)
        if redirect:
            return redirect
        form = await request.form()
        bad = _csrf_fail(request, form.get("csrf_token", ""))
        if bad:
            return bad
        try:
            if actor["role"] != "admin":
                raise VaultError("Only an admin can restore a backup.", 403)
            if str(form.get("confirm", "")).strip() != "RESTORE":
                raise VaultError("Type RESTORE in the box to confirm. Restoring replaces all current vault data.", 400)
            up = form.get("backup")
            data = await up.read() if up is not None and hasattr(up, "read") else b""
            info = vault.restore_shared(actor, data, ip=_client_ip(request))
            msg = "Backup restored. %d patients and %d staff accounts are back." % (info["patients"], info["users"])
            resp = RedirectResponse("/vault/audit?msg=" + quote_plus(msg), status_code=303)
            uid = vault.user_id_for(actor["email"])
            if uid:
                resp.set_cookie("hold_vault_session", _session(uid), httponly=True, samesite="lax",
                                secure=request.url.scheme == "https", max_age=8 * 3600)
            return resp
        except VaultError as exc:
            return RedirectResponse("/vault/audit?err=" + quote_plus(str(exc)), status_code=303)

    @app.post("/vault/backup")
    def vault_backup(request: Request, csrf_token: str = Form("")):
        actor, redirect = _need_user(request)
        if redirect:
            return redirect
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        try:
            info = vault.backup(actor, ip=_client_ip(request))
            if info.get("blob") is not None:
                return Response(content=info["blob"], media_type="application/octet-stream",
                                headers={"Content-Disposition": 'attachment; filename="%s"' % info["file"],
                                         "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
                                         "X-Backup-Sha256": info["sha256"]})
            return RedirectResponse("/vault/audit?msg=Backup+created+" + info["file"], status_code=303)
        except VaultError as exc:
            return RedirectResponse("/vault/audit?err=" + quote_plus(str(exc)), status_code=303)

    @app.post("/vault/users")
    def vault_add_user(request: Request, email: str = Form(""), name: str = Form(""), role: str = Form("nurse"), password: str = Form(""), csrf_token: str = Form("")):
        actor, redirect = _need_user(request)
        if redirect:
            return redirect
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        try:
            if actor["role"] != "admin":
                raise VaultError("Only an admin can add users.", 403)
            vault.create_user(email, name, role, password, actor=actor["email"], actor_name=actor.get("name", ""), ip=_client_ip(request))
            return RedirectResponse("/vault/audit?msg=" + quote_plus("User added successfully."), status_code=303)
        except VaultError as exc:
            return RedirectResponse("/vault/audit?err=" + quote_plus(str(exc)), status_code=303)

    return app

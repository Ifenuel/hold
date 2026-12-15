"""Small web app: upload an email, get a verdict, download the evidence pack."""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time

from .vault import Vault, VaultError, DEMOGRAPHIC, CLINICAL
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, FileResponse, Response
from io import BytesIO
from .pdf import build_pdf
from .recall import build_recall_letter
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles

from . import config
from .service import Hold
from .callsheet import OUTCOMES, build_call_sheet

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


def create_app(data_dir: str | None = None, online: bool | None = None) -> FastAPI:
    app = FastAPI(title="Hold", docs_url=None, redoc_url=None)
    app.mount("/static", StaticFiles(directory=str(HERE / "static")), name="static")
    templates = Jinja2Templates(directory=str(HERE / "templates"))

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
        if fresh:
            response.set_cookie("hold_csrf", token, httponly=True, samesite="lax",
                                secure=request.url.scheme == "https", max_age=60 * 60 * 12)
        return response
    hold = Hold(data_dir, online=online)
    vault = Vault(hold.data_dir)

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

    def _chart_from_form(form) -> dict:
        return {k: form.get(k, "") for k in DEMOGRAPHIC + CLINICAL}

    def _ctx(request: Request, **kw):
        base = {"request": request, "demo": DEMO_CASES, "own_domains": config.OWN_DOMAINS,
                "csrf_token": getattr(request.state, "csrf_token", "")}
        base.update(kw)
        return base

    @app.get("/healthz")
    def healthz():
        return {"ok": True, "service": "hold"}

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request, error: str = ""):
        return templates.TemplateResponse(request, "index.html", _ctx(request, cases=hold.cases(8), suppliers=hold.suppliers(), error=error))

    def _csrf_fail(request: Request, given: str):
        if not given or not hmac.compare_digest(given, request.cookies.get("hold_csrf", "")):
            return HTMLResponse("<h1>This form cannot be used</h1><p>Open the page again and send it from there.</p>",
                                status_code=403, headers=SECURITY_HEADERS)
        return None

    @app.post("/check")
    async def check(request: Request, raw: str = Form(""), file: UploadFile | None = File(None), csrf_token: str = Form("")):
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
            return RedirectResponse("/?error=Add+an+email+file+or+paste+the+email", status_code=303)
        if len(data) > MAX_BYTES:
            return RedirectResponse("/?error=That+file+is+too+big.+Keep+it+under+2+MB", status_code=303)
        if b"From:" not in data[:20000] and b"from:" not in data[:20000]:
            return RedirectResponse("/?error=That+does+not+look+like+a+full+email+with+headers.+Download+the+original+.eml", status_code=303)
        report = hold.check(data, name)
        return RedirectResponse("/case/" + report["case_id"], status_code=303)

    @app.get("/demo/{key}")
    def demo(key: str):
        for d in DEMO_CASES:
            if d["key"] == key:
                p = DEMO_DIR / d["file"]
                if not p.exists():
                    raise HTTPException(404, "Demo file missing")
                report = hold.check(p.read_bytes(), d["file"])
                return RedirectResponse("/case/" + report["case_id"], status_code=303)
        raise HTTPException(404, "Unknown demo")

    @app.get("/case/{case_id}", response_class=HTMLResponse)
    def case_page(request: Request, case_id: str):
        report = hold.case(case_id)
        if not report:
            raise HTTPException(404, "Case not found")
        return templates.TemplateResponse(request, "report.html", _ctx(request, r=report, case_id=case_id))

    @app.get("/case/{case_id}/evidence.pdf")
    def case_pdf(case_id: str):
        p = hold.pdf_path(case_id)
        if p.exists():
            return FileResponse(str(p), media_type="application/pdf", filename="hold-evidence-%s.pdf" % case_id)
        report = hold.case(case_id)
        if not report:
            raise HTTPException(404, "Case not found")
        buf = BytesIO()
        build_pdf(report, case_id, buf, report.get("custody"))
        return Response(content=buf.getvalue(), media_type="application/pdf",
                        headers={"Content-Disposition": 'attachment; filename="hold-evidence-%s.pdf"' % case_id})

    @app.get("/case/{case_id}/recall-letter.pdf")
    def case_recall_pdf(case_id: str):
        report = hold.case(case_id)
        if not report:
            raise HTTPException(404, "Case not found")
        buf = BytesIO()
        build_recall_letter(report, buf)
        return Response(content=buf.getvalue(), media_type="application/pdf",
                        headers={"Content-Disposition": 'attachment; filename="hold-recall-%s.pdf"' % case_id})

    @app.get("/case/{case_id}/report.json")
    def case_json(case_id: str):
        report = hold.case(case_id)
        if not report:
            raise HTTPException(404, "Case not found")
        return JSONResponse(report)

    @app.post("/api/v1/check")
    async def api_check(request: Request, file: UploadFile | None = File(None)):
        wanted = os.environ.get("HOLD_API_KEY", "")
        given = request.headers.get("x-api-key", "")
        if not wanted or not hmac.compare_digest(given, wanted):
            return JSONResponse({"detail": "A valid X-Api-Key header is needed."}, status_code=401, headers=SECURITY_HEADERS)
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
            raw = (body or {}).get("raw", "")
            if isinstance(raw, str) and raw.strip():
                data = raw.encode("utf-8", errors="replace")
                name = "api-email.eml"
        if not data or len(data) > MAX_BYTES:
            return JSONResponse({"detail": "Send a .eml file or raw email text under 2 MB."}, status_code=422, headers=SECURITY_HEADERS)
        if b"From:" not in data[:20000] and b"from:" not in data[:20000]:
            return JSONResponse({"detail": "That does not look like a full email with headers."}, status_code=422, headers=SECURITY_HEADERS)
        report = hold.check(data, name)
        return JSONResponse({"case_id": report["case_id"], "verdict": report["verdict"], "score": report["score"],
                             "headline": report["headline"], "summary": report["summary"], "findings": report["findings"],
                             "report_url": "/case/" + report["case_id"]}, headers=SECURITY_HEADERS)

    @app.get("/hospitals", response_class=HTMLResponse)
    def hospitals_page(request: Request):
        return templates.TemplateResponse(request, "hospitals.html", _ctx(request))

    @app.get("/suppliers", response_class=HTMLResponse)
    def suppliers_page(request: Request, msg: str = ""):
        rows = hold.suppliers()
        for s in rows:
            s["calls"] = hold.calls(int(s["id"]), 5)
        return templates.TemplateResponse(request, "suppliers.html", _ctx(request, suppliers=rows, msg=msg, outcomes=OUTCOMES))

    @app.post("/suppliers/add")
    def supplier_add(request: Request, name: str = Form(...), domain: str = Form(""), email: str = Form(""), bank: str = Form(""), account: str = Form(""), phone: str = Form(""), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        if name.strip():
            hold.add_supplier(name, domain, email, bank, account, phone)
            return RedirectResponse("/suppliers?msg=Supplier+saved", status_code=303)
        return RedirectResponse("/suppliers?msg=Type+a+supplier+name", status_code=303)

    @app.post("/suppliers/{supplier_id}/delete")
    def supplier_delete(request: Request, supplier_id: int, csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        hold.delete_supplier(supplier_id)
        return RedirectResponse("/suppliers?msg=Supplier+removed", status_code=303)

    @app.get("/suppliers/{supplier_id}/call-sheet.pdf")
    def supplier_call_sheet(supplier_id: int, case_id: str = ""):
        s = hold.supplier(supplier_id)
        if not s:
            raise HTTPException(404, "Supplier not found")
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
        if not hold.supplier(supplier_id):
            raise HTTPException(404, "Supplier not found")
        if outcome not in OUTCOMES:
            return RedirectResponse("/suppliers?msg=Choose+a+call+outcome", status_code=303)
        hold.log_call(supplier_id, outcome, notes, case_id)
        return RedirectResponse("/suppliers?msg=Call+logged#supplier-%s" % supplier_id, status_code=303)

    @app.get("/vault")
    def vault_home(request: Request):
        return RedirectResponse("/vault/records" if _actor(request) else "/vault/login", status_code=303)

    @app.get("/vault/login", response_class=HTMLResponse)
    def vault_login_page(request: Request):
        n = len(vault.users())
        setup = n == 0 and os.environ.get("HOLD_VAULT_SETUP", "") == "1"
        return templates.TemplateResponse(request, "vault_login.html", _ctx(request, error="", users=n, setup=setup))

    @app.post("/vault/setup")
    def vault_setup(request: Request, email: str = Form(""), name: str = Form(""), password: str = Form(""), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        if len(vault.users()) > 0 or os.environ.get("HOLD_VAULT_SETUP", "") != "1":
            return RedirectResponse("/vault/login", status_code=303)
        try:
            user = vault.create_user(email, name, "admin", password, actor="setup")
        except VaultError as exc:
            return templates.TemplateResponse(request, "vault_login.html", _ctx(request, error=str(exc), users=0, setup=True), status_code=422)
        found = vault.auth(email, password)
        resp = RedirectResponse("/vault/records", status_code=303)
        resp.set_cookie("hold_vault_session", _session(found["id"]), httponly=True, samesite="lax",
                        secure=request.url.scheme == "https", max_age=8 * 3600)
        return resp

    @app.post("/vault/login")
    def vault_login(request: Request, email: str = Form(""), password: str = Form(""), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        user = vault.auth(email, password)
        if not user:
            return templates.TemplateResponse(request, "vault_login.html", _ctx(request, error="Wrong email or password.", users=len(vault.users())), status_code=401)
        resp = RedirectResponse("/vault/records", status_code=303)
        resp.set_cookie("hold_vault_session", _session(user["id"]), httponly=True, samesite="lax",
                        secure=request.url.scheme == "https", max_age=8 * 3600)
        return resp

    @app.post("/vault/logout")
    def vault_logout(request: Request, csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        resp = RedirectResponse("/vault/login", status_code=303)
        resp.delete_cookie("hold_vault_session")
        return resp

    def _need_user(request: Request):
        actor = _actor(request)
        if not actor:
            return None, RedirectResponse("/vault/login", status_code=303)
        return actor, None

    @app.get("/vault/records", response_class=HTMLResponse)
    def vault_records(request: Request, error: str = ""):
        actor, redirect = _need_user(request)
        if redirect:
            return redirect
        return templates.TemplateResponse(request, "vault_records.html", _ctx(request, actor=actor, patients=vault.list_patients(actor), error=error))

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
            code = vault.register_patient(actor, _chart_from_form(form), form.get("visit_note", ""))
        except VaultError as exc:
            return templates.TemplateResponse(request, "vault_record.html", _ctx(request, actor=actor, mode="new", code="", r=None, history=[], error=str(exc)), status_code=exc.status)
        return RedirectResponse("/vault/records/" + code, status_code=303)

    @app.get("/vault/records/{code}", response_class=HTMLResponse)
    def vault_record_page(request: Request, code: str, error: str = "", msg: str = ""):
        actor, redirect = _need_user(request)
        if redirect:
            return redirect
        try:
            r = vault.get_patient(actor, code)
            hist = vault.history(actor, code) if actor["role"] != "reception" else []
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
            vault.add_clinical(actor, code, kind, dict(form))
        except VaultError as exc:
            r = vault.get_patient(actor, code)
            hist = vault.history(actor, code) if actor["role"] != "reception" else []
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
            vault.add_version(actor, code, _chart_from_form(form), form.get("visit_note", ""))
        except VaultError as exc:
            r = vault.get_patient(actor, code)
            hist = vault.history(actor, code) if actor["role"] != "reception" else []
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
            vault.export_pdf(actor, code, str(out))
        except VaultError as exc:
            raise HTTPException(exc.status, str(exc))
        return FileResponse(str(out), media_type="application/pdf", filename="hold-vault-%s.pdf" % code)

    @app.get("/vault/records/{code}/export.json")
    def vault_export(request: Request, code: str):
        actor, redirect = _need_user(request)
        if redirect:
            return redirect
        try:
            return JSONResponse(vault.export_case(actor, code), headers=SECURITY_HEADERS)
        except VaultError as exc:
            raise HTTPException(exc.status, str(exc))

    @app.get("/vault/audit", response_class=HTMLResponse)
    def vault_audit_page(request: Request, msg: str = ""):
        actor, redirect = _need_user(request)
        if redirect:
            return redirect
        try:
            log = vault.audit_log(actor)
        except VaultError as exc:
            raise HTTPException(exc.status, str(exc))
        return templates.TemplateResponse(request, "vault_audit.html", _ctx(request, actor=actor, log=log, users=vault.users(), backups=vault.backups(), msg=msg))

    @app.post("/vault/backup")
    def vault_backup(request: Request, csrf_token: str = Form("")):
        actor, redirect = _need_user(request)
        if redirect:
            return redirect
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        try:
            info = vault.backup(actor)
            return RedirectResponse("/vault/audit?msg=Backup+created+" + info["file"], status_code=303)
        except VaultError as exc:
            raise HTTPException(exc.status, str(exc))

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
            vault.create_user(email, name, role, password, actor=actor["email"])
            return RedirectResponse("/vault/audit?msg=User+added", status_code=303)
        except VaultError as exc:
            raise HTTPException(exc.status, str(exc))

    return app

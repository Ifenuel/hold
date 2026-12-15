"""Small web app: upload an email, get a verdict, download the evidence pack."""
from __future__ import annotations

import hmac
import os
import secrets
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, FileResponse
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles

from . import config
from .service import Hold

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
        if not p.exists():
            raise HTTPException(404, "Evidence pack not found")
        return FileResponse(str(p), media_type="application/pdf", filename="hold-evidence-%s.pdf" % case_id)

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
    def suppliers_page(request: Request):
        return templates.TemplateResponse(request, "suppliers.html", _ctx(request, suppliers=hold.suppliers()))

    @app.post("/suppliers/add")
    def supplier_add(request: Request, name: str = Form(...), domain: str = Form(""), email: str = Form(""), bank: str = Form(""), account: str = Form(""), csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        if name.strip():
            hold.add_supplier(name, domain, email, bank, account)
        return RedirectResponse("/suppliers", status_code=303)

    @app.post("/suppliers/{supplier_id}/delete")
    def supplier_delete(request: Request, supplier_id: int, csrf_token: str = Form("")):
        bad = _csrf_fail(request, csrf_token)
        if bad:
            return bad
        hold.delete_supplier(supplier_id)
        return RedirectResponse("/suppliers", status_code=303)

    return app

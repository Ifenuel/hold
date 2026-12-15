"""Small web app: upload an email, get a verdict, download the evidence pack."""
from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, FileResponse
from fastapi.templating import Jinja2Templates

from . import config
from .service import Hold

HERE = Path(__file__).resolve().parent
DEMO_DIR = HERE.parent / "demo"
MAX_BYTES = 2 * 1024 * 1024

DEMO_CASES = [
    {"key": "invoice", "file": "real-payment-lure.eml", "label": "Payment lure", "note": "Real phishing email, free mail sender"},
    {"key": "cloud", "file": "real-cloud-suspension.eml", "label": "Suspended account", "note": "Real phishing email, no SPF, DKIM or DMARC"},
    {"key": "payout", "file": "real-payout-lure.eml", "label": "Payout claim", "note": "Real phishing email, broken DKIM"},
]


def create_app(data_dir: str | None = None, online: bool | None = None) -> FastAPI:
    app = FastAPI(title="Hold", docs_url=None, redoc_url=None)
    templates = Jinja2Templates(directory=str(HERE / "templates"))
    hold = Hold(data_dir, online=online)

    def _ctx(request: Request, **kw):
        base = {"request": request, "demo": DEMO_CASES, "own_domains": config.OWN_DOMAINS}
        base.update(kw)
        return base

    @app.get("/healthz")
    def healthz():
        return {"ok": True, "service": "hold"}

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request, error: str = ""):
        return templates.TemplateResponse(request, "index.html", _ctx(request, cases=hold.cases(8), suppliers=hold.suppliers(), error=error))

    @app.post("/check")
    async def check(request: Request, raw: str = Form(""), file: UploadFile | None = File(None)):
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

    @app.get("/suppliers", response_class=HTMLResponse)
    def suppliers_page(request: Request):
        return templates.TemplateResponse(request, "suppliers.html", _ctx(request, suppliers=hold.suppliers()))

    @app.post("/suppliers/add")
    def supplier_add(name: str = Form(...), domain: str = Form(""), email: str = Form(""), bank: str = Form(""), account: str = Form("")):
        if name.strip():
            hold.add_supplier(name, domain, email, bank, account)
        return RedirectResponse("/suppliers", status_code=303)

    @app.post("/suppliers/{supplier_id}/delete")
    def supplier_delete(supplier_id: int):
        hold.delete_supplier(supplier_id)
        return RedirectResponse("/suppliers", status_code=303)

    return app

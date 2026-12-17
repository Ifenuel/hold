"""FastAPI app for the self-hosted Hold Platform backend."""
from __future__ import annotations

import json
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse

from .config import Settings
from .db import make_session_factory
from .mail.base import MailError
from .mail.manager import MailManager
from .security import AuthError, role_allows, sign_session, verify_session
from .service import PlatformService, ServiceError

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


def _bearer(authorization: str = Header(default="")) -> str:
    if not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "Missing bearer token.")
    token = authorization[7:].strip()
    if not token:
        raise HTTPException(401, "Missing bearer token.")
    return token


def create_app(settings: Settings | None = None, session_factory=None) -> FastAPI:
    settings = settings or Settings.from_env()
    if not settings.secret:
        raise RuntimeError("Settings.secret is required.")
    session_factory = session_factory or make_session_factory(settings.database_url)
    service = PlatformService(session_factory, settings)
    service.ensure_bootstrap_owner()

    mail_manager = MailManager(service, settings)

    app = FastAPI(title="Hold Platform", docs_url="/api/docs", redoc_url=None)
    app.state.settings = settings
    app.state.service = service
    app.state.mail_manager = mail_manager

    @app.middleware("http")
    async def hardening(request: Request, call_next):
        length = request.headers.get("content-length")
        if length and length.isdigit() and int(length) > 6 * 1024 * 1024:
            return JSONResponse(status_code=413, content={"detail": "Request body is too large."}, headers=SECURITY_HEADERS)
        response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        return response

    @app.exception_handler(AuthError)
    async def auth_error(_request: Request, exc: AuthError):
        return JSONResponse(status_code=exc.status, content={"detail": str(exc)}, headers=SECURITY_HEADERS)

    @app.exception_handler(ServiceError)
    async def service_error(_request: Request, exc: ServiceError):
        return JSONResponse(status_code=exc.status, content={"detail": str(exc)}, headers=SECURITY_HEADERS)

    @app.exception_handler(MailError)
    async def mail_error(_request: Request, exc: MailError):
        return JSONResponse(status_code=exc.status, content={"detail": str(exc)}, headers=SECURITY_HEADERS)

    def current_user(request: Request, token: str = Depends(_bearer)) -> dict:
        payload = verify_session(token, settings.secret)
        if not payload or payload.get("typ") != "user":
            raise HTTPException(401, "Session is invalid or expired.")
        user = service.get_user(str(payload.get("sub", "")))
        if not user or user["org_id"] != payload.get("org"):
            raise HTTPException(401, "Session is invalid.")
        return user

    def require_role(minimum: str):
        def dep(user: dict = Depends(current_user)) -> dict:
            if not role_allows(user["role"], minimum):
                raise HTTPException(403, "Your role cannot do this.")
            return user
        return dep

    def current_device(request: Request, token: str = Depends(_bearer)) -> dict:
        device = service.device_from_token(token)
        if not device:
            raise HTTPException(401, "Device token is invalid.")
        return device

    def client_ip(request: Request) -> str:
        if settings.trust_proxy_headers:
            raw = request.headers.get("x-forwarded-for", "") or request.headers.get("x-real-ip", "")
            return raw.split(",")[0].strip()[:64]
        return (request.client.host if request.client else "")[:64]

    @app.get("/healthz")
    def healthz():
        return {"ok": True, "service": "hold-platform"}

    # ---- auth ----
    @app.post("/api/v1/auth/login")
    def login(body: dict, request: Request):
        email = str(body.get("email", ""))
        password = str(body.get("password", ""))
        user = service.authenticate(email, password)
        if not user:
            raise HTTPException(401, "Wrong email or password.")
        token = sign_session({"typ": "user", "sub": user["id"], "org": user["org_id"], "role": user["role"]},
                             settings.secret, settings.session_hours * 3600)
        with service.Session() as s:
            service.audit(s, user["org_id"], "user", user["id"], "auth.login", user["email"], ip=client_ip(request))
            s.commit()
        return {"token": token, "user": user}

    @app.get("/api/v1/auth/me")
    def me(user: dict = Depends(current_user)):
        return {"user": user}

    @app.get("/api/v1/org")
    def org_info(user: dict = Depends(current_user)):
        org = service.get_org(user["org_id"])
        if not org:
            raise HTTPException(404, "Organisation not found.")
        return {"org": org, "summary": service.summary(user["org_id"])}

    @app.post("/api/v1/users", status_code=201)
    def create_user(body: dict, user: dict = Depends(require_role("admin"))):
        out = service.create_user(user["org_id"], user["id"], str(body.get("email", "")), str(body.get("name", "")),
                                  str(body.get("role", "viewer")), str(body.get("password", "")))
        return {"user": out}

    @app.get("/api/v1/users")
    def list_users(user: dict = Depends(require_role("admin"))):
        return {"users": service.list_users(user["org_id"])}

    @app.delete("/api/v1/users/{user_id}")
    def remove_user(user_id: str, user: dict = Depends(require_role("admin"))):
        out = service.remove_user(user["org_id"], user["id"], user_id)
        if not out:
            raise HTTPException(404, "User not found.")
        return {"user": out}

    # ---- enrollment ----
    @app.post("/api/v1/enrollment-tokens", status_code=201)
    def create_enrollment_token(body: dict, user: dict = Depends(require_role("admin"))):
        label = str(body.get("label", ""))
        minutes = body.get("expires_minutes")
        if minutes is not None and (isinstance(minutes, bool) or not isinstance(minutes, int)):
            raise HTTPException(422, "expires_minutes must be a number.")
        return service.create_enrollment_token(user["org_id"], user["id"], label, minutes)

    @app.post("/api/v1/devices/enroll")
    def enroll_device(body: dict):
        out = service.enroll_device(body)
        with service.Session() as s:
            service.audit(s, out["org_id"], "device", "", "device.enrolled.via_token", out["device_id"])
            s.commit()
        return out

    # ---- device routes (device token) ----
    @app.get("/api/v1/devices/me/policy")
    def device_policy(device: dict = Depends(current_device)):
        pol = service.get_policy(device["org_id"])
        return {"policy": pol["settings"], "version": pol["version"], "updated_at": pol["updated_at"]}

    @app.post("/api/v1/devices/me/reports", status_code=201)
    def device_report(body: dict, device: dict = Depends(current_device)):
        return service.submit_report(device, body)

    # ---- admin and dashboard reads ----
    @app.get("/api/v1/summary")
    def summary(user: dict = Depends(current_user)):
        return {"summary": service.summary(user["org_id"])}

    @app.get("/api/v1/devices")
    def list_devices(platform: str = "", min_risk: int = 0, user: dict = Depends(current_user)):
        return {"devices": service.list_devices(user["org_id"], platform, min_risk)}

    @app.delete("/api/v1/devices/{device_id}")
    def remove_device(device_id: str, user: dict = Depends(require_role("admin"))):
        out = service.remove_device(user["org_id"], user["id"], device_id)
        if not out:
            raise HTTPException(404, "Device not found.")
        return {"device": out}

    @app.get("/api/v1/devices/{device_id}")
    def get_device(device_id: str, user: dict = Depends(current_user)):
        dev = service.get_device(user["org_id"], device_id)
        if not dev:
            raise HTTPException(404, "Device not found.")
        return {"device": dev}

    @app.get("/api/v1/devices/{device_id}/reports")
    def device_reports(device_id: str, user: dict = Depends(current_user)):
        if not service.get_device(user["org_id"], device_id):
            raise HTTPException(404, "Device not found.")
        return {"reports": service.list_reports(user["org_id"], device_id)}

    @app.get("/api/v1/reports/{report_id}")
    def get_report(report_id: str, user: dict = Depends(current_user)):
        rep = service.get_report(user["org_id"], report_id)
        if not rep:
            raise HTTPException(404, "Report not found.")
        return {"report": rep}

    @app.get("/api/v1/alerts")
    def list_alerts(status: str = "", user: dict = Depends(current_user)):
        return {"alerts": service.list_alerts(user["org_id"], status)}

    @app.post("/api/v1/alerts/{alert_id}/resolve")
    def resolve_alert(alert_id: str, user: dict = Depends(require_role("analyst"))):
        alert = service.resolve_alert(user["org_id"], alert_id, user["id"])
        if not alert:
            raise HTTPException(404, "Alert not found.")
        return {"alert": alert}

    @app.delete("/api/v1/alerts/{alert_id}")
    def delete_alert(alert_id: str, user: dict = Depends(require_role("analyst"))):
        alert = service.delete_alert(user["org_id"], alert_id, user["id"])
        if not alert:
            raise HTTPException(404, "Alert not found.")
        return {"alert": alert}

    @app.get("/api/v1/policy")
    def get_policy(user: dict = Depends(current_user)):
        return {"policy": service.get_policy(user["org_id"])}

    @app.put("/api/v1/policy")
    def put_policy(body: dict, user: dict = Depends(require_role("admin"))):
        settings_in = body.get("settings", body)
        out = service.update_policy(user["org_id"], user["id"], settings_in)
        return {"policy": out}

    @app.get("/api/v1/audit")
    def audit_log(limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0),
                  user: dict = Depends(require_role("admin"))):
        return {"audit": service.list_audit(user["org_id"], limit, offset),
                "total": service.count_audit(user["org_id"]), "limit": limit, "offset": offset}

    # ---- mail protection (Microsoft 365 and Google Workspace) ----
    @app.post("/api/v1/mail/connections", status_code=201)
    def create_mail_connection(body: dict, user: dict = Depends(require_role("admin"))):
        return {"connection": mail_manager.add_connection(user["org_id"], user["id"], body)}

    @app.get("/api/v1/mail/connections")
    def list_mail_connections(user: dict = Depends(current_user)):
        return {"connections": mail_manager.list_connections(user["org_id"])}

    @app.post("/api/v1/mail/connections/{connection_id}/scan")
    def scan_mail_connection(connection_id: str, body: dict | None = None, user: dict = Depends(require_role("analyst"))):
        limit = int((body or {}).get("limit", 20))
        return mail_manager.scan_connection(user["org_id"], user["id"], connection_id, limit)

    @app.delete("/api/v1/mail/connections/{connection_id}")
    def delete_mail_connection(connection_id: str, user: dict = Depends(require_role("admin"))):
        row = mail_manager.delete_connection(user["org_id"], user["id"], connection_id)
        if not row:
            raise HTTPException(404, "Mail connection not found.")
        return {"connection": row}

    @app.get("/api/v1/mail/scans")
    def list_mail_scans(connection_id: str = "", user: dict = Depends(current_user)):
        return {"scans": mail_manager.list_scans(user["org_id"], connection_id)}

    # ---- integrations (Wazuh, Velociraptor, Suricata, Zeek, OpenSearch, webhook) ----
    def current_integration(request: Request, authorization: str = Header(default="")) -> dict:
        token = authorization[7:].strip() if authorization.lower().startswith("bearer ") else ""
        token = token or request.headers.get("x-hold-integration", "").strip()
        row = service.integration_from_token(token)
        if not row:
            raise HTTPException(401, "Integration token is invalid or disabled.")
        return row

    @app.post("/api/v1/integrations", status_code=201)
    def create_integration(body: dict, user: dict = Depends(require_role("admin"))):
        out = service.create_integration(user["org_id"], user["id"], str(body.get("name") or ""),
                                         str(body.get("kind") or ""), body.get("config") or {})
        return {"integration": out}

    @app.get("/api/v1/integrations")
    def list_integrations(user: dict = Depends(current_user)):
        return {"integrations": service.list_integrations(user["org_id"])}

    @app.delete("/api/v1/integrations/{integration_id}")
    def delete_integration(integration_id: str, user: dict = Depends(require_role("admin"))):
        row = service.delete_integration(user["org_id"], user["id"], integration_id)
        if not row:
            raise HTTPException(404, "Integration not found.")
        return {"integration": row}

    @app.post("/api/v1/integrations/{integration_id}/ingest")
    async def ingest_integration(integration_id: str, request: Request, integration: dict = Depends(current_integration)):
        if integration.get("id") != integration_id:
            raise HTTPException(403, "This token belongs to another integration.")
        ctype = (request.headers.get("content-type") or "").lower()
        raw = await request.body()
        if len(raw) > 4 * 1024 * 1024:
            raise HTTPException(413, "Event body is too large.")
        if "application/x-ndjson" in ctype or "ndjson" in ctype:
            payload = []
            for line in raw.decode("utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    payload.append(json.loads(line))
                except Exception:
                    continue
        else:
            try:
                payload = json.loads(raw.decode("utf-8") or "{}")
            except Exception:
                raise HTTPException(422, "Body must be JSON or NDJSON.")
        ip_val = request.client.host if request.client else ""
        if settings.trust_proxy_headers:
            ip_val = (request.headers.get("x-forwarded-for", "") or "").split(",")[0].strip()[:64] or ip_val
        return service.ingest_integration(integration, payload, ip=ip_val[:64])

    @app.post("/api/v1/integrations/{integration_id}/scan")
    def scan_integration(integration_id: str, user: dict = Depends(require_role("analyst"))):
        return service.scan_integration(user["org_id"], user["id"], integration_id)

    @app.get("/api/v1/backup")
    def export_backup(request: Request, user: dict = Depends(require_role("owner"))):
        return service.export_org(user["org_id"], user["id"], ip=client_ip(request))

    # Dashboard routes are added by hold_platform.dashboard.
    try:
        from .dashboard import attach_dashboard
        attach_dashboard(app, service, settings)
    except Exception:
        pass

    return app

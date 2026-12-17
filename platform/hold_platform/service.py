"""Multi-tenant service layer. Every read and write is scoped by org_id."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from .db import (Alert, AuditLog, Device, DeviceReport, EnrollmentToken, Integration, Org, Policy, User,
                 now_iso, new_id)


class ServiceError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def _iso_after(minutes: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _org_scoped(model, org_id: str):
    return select(model).where(model.org_id == org_id)


class PlatformService:
    def __init__(self, session_factory, settings):
        self.Session = session_factory
        self.settings = settings

    # --- audit ---
    def audit(self, session, org_id: str, actor_type: str, actor_id: str, action: str,
              target: str = "", detail: dict | None = None, ip: str = "") -> None:
        session.add(AuditLog(org_id=org_id, actor_type=actor_type, actor_id=actor_id,
                             action=action, target=target, detail=detail or {}, ip=ip))

    def ensure_bootstrap_owner(self) -> dict | None:
        """Create the first owner from environment values on a fresh online database."""
        from .db import Org
        if not (self.settings.bootstrap_org and self.settings.bootstrap_owner_email and self.settings.bootstrap_owner_password):
            return None
        with self.Session() as s:
            existing = s.scalar(select(Org).limit(1))
            if existing:
                return None
        return self.create_org(self.settings.bootstrap_org, self.settings.bootstrap_owner_email,
                               self.settings.bootstrap_owner_password, self.settings.bootstrap_owner_name)

    # --- organisations and users ---
    def create_org(self, name: str, admin_email: str, admin_password: str, admin_name: str = "") -> dict:
        from .security import hash_password, validate_policy, DEFAULT_POLICY
        name = (name or "").strip()
        email = (admin_email or "").strip().lower()
        if not name or not email or len(admin_password or "") < 10:
            raise ServiceError("Organisation name, admin email and a password of at least 10 characters are required.", 422)
        with self.Session() as s:
            if s.scalar(select(User).where(User.email == email)):
                raise ServiceError("A user with this email already exists.", 409)
            org = Org(id=new_id("org"), name=name)
            s.add(org)
            s.flush()
            salt, digest = hash_password(admin_password)
            user = User(org_id=org.id, email=email, name=admin_name or "Owner", role="owner",
                        password_salt=salt, password_hash=digest)
            s.add(user)
            pol = Policy(org_id=org.id, settings=validate_policy(DEFAULT_POLICY), version=1)
            s.add(pol)
            s.flush()
            self.audit(s, org.id, "user", user.id, "org.created", org.id)
            s.commit()
            return {"org_id": org.id, "user_id": user.id, "email": email, "role": "owner"}

    def create_user(self, org_id: str, actor_id: str, email: str, name: str, role: str, password: str) -> dict:
        from .security import ROLES, hash_password
        email = (email or "").strip().lower()
        if role not in ROLES or not email or len(password or "") < 10:
            raise ServiceError("Valid email, role and a password of at least 10 characters are required.", 422)
        with self.Session() as s:
            if s.scalar(select(User).where(User.email == email)):
                raise ServiceError("A user with this email already exists.", 409)
            salt, digest = hash_password(password)
            user = User(org_id=org_id, email=email, name=(name or "").strip(), role=role,
                        password_salt=salt, password_hash=digest)
            s.add(user)
            s.flush()
            self.audit(s, org_id, "user", actor_id, "user.created", user.id, {"role": role, "email": user.email})
            s.commit()
            return {"id": user.id, "org_id": org_id, "email": user.email, "name": user.name,
                    "role": user.role, "created_at": user.created_at}

    def remove_user(self, org_id: str, actor_id: str, user_id: str) -> dict | None:
        """Soft-remove a team member. The account keeps its history and cannot sign in."""
        with self.Session() as s:
            user = s.scalar(select(User).where(User.org_id == org_id, User.id == user_id))
            if not user:
                return None
            if user.id == actor_id:
                raise ServiceError("You cannot remove your own account.", 400)
            if not user.active:
                return {"id": user.id, "email": user.email, "name": user.name, "role": user.role, "active": False}
            actor = s.get(User, actor_id)
            if user.role == "owner":
                if not actor or actor.role != "owner":
                    raise ServiceError("Only an owner can remove another owner.", 403)
                others = [u for u in s.scalars(select(User).where(User.org_id == org_id, User.role == "owner", User.active == True)).all() if u.id != user.id]  # noqa: E712
                if not others:
                    raise ServiceError("Keep at least one owner in the workspace.", 400)
            user.active = False
            self.audit(s, org_id, "user", actor_id, "user.removed", user.id, {"email": user.email, "role": user.role})
            s.commit()
            return {"id": user.id, "email": user.email, "name": user.name, "role": user.role, "active": False}

    def authenticate(self, email: str, password: str) -> dict | None:
        from .security import verify_password
        email = (email or "").strip().lower()
        with self.Session() as s:
            user = s.scalar(select(User).where(User.email == email, User.active == True))  # noqa: E712
            if not user or not verify_password(password, user.password_salt, user.password_hash):
                return None
            return {"id": user.id, "org_id": user.org_id, "email": user.email, "name": user.name, "role": user.role}

    def get_user(self, user_id: str) -> dict | None:
        with self.Session() as s:
            u = s.get(User, user_id)
            if not u or not u.active:
                return None
            return {"id": u.id, "org_id": u.org_id, "email": u.email, "name": u.name, "role": u.role}

    def list_users(self, org_id: str) -> list[dict]:
        with self.Session() as s:
            rows = s.scalars(select(User).where(User.org_id == org_id).order_by(User.created_at.desc(), User.email)).all()
            return [{"id": u.id, "email": u.email, "name": u.name, "role": u.role,
                     "active": u.active, "created_at": u.created_at} for u in rows]

    def get_org(self, org_id: str) -> dict | None:
        with self.Session() as s:
            o = s.get(Org, org_id)
            if not o:
                return None
            return {"id": o.id, "name": o.name, "created_at": o.created_at}

    # --- policy ---
    def get_policy(self, org_id: str) -> dict:
        from .security import DEFAULT_POLICY, validate_policy
        with self.Session() as s:
            p = s.scalar(select(Policy).where(Policy.org_id == org_id))
            if not p:
                p = Policy(org_id=org_id, settings=validate_policy(DEFAULT_POLICY), version=1)
                s.add(p)
                s.commit()
            return {"org_id": org_id, "settings": p.settings, "version": p.version, "updated_at": p.updated_at}

    def update_policy(self, org_id: str, actor_id: str, settings: dict) -> dict:
        from .security import validate_policy
        clean = validate_policy(settings)
        with self.Session() as s:
            p = s.scalar(select(Policy).where(Policy.org_id == org_id))
            if not p:
                p = Policy(org_id=org_id, settings=clean, version=1)
                s.add(p)
            else:
                p.settings = clean
                p.version = int(p.version) + 1
                p.updated_by = actor_id
                p.updated_at = now_iso()
            self.audit(s, org_id, "user", actor_id, "policy.updated", org_id,
                       {"version": p.version, "keys": sorted(clean.keys())})
            s.commit()
            return {"org_id": org_id, "settings": p.settings, "version": p.version, "updated_at": p.updated_at}

    # --- enrollment and devices ---
    def create_enrollment_token(self, org_id: str, actor_id: str, label: str = "", expires_minutes: int | None = None) -> dict:
        from .security import hash_token, new_token
        minutes = int(expires_minutes or self.settings.enrollment_minutes)
        if not (1 <= minutes <= 10080):
            raise ServiceError("Enrollment token expiry must be from 1 minute to 7 days.", 422)
        token = new_token("hx_enroll")
        with self.Session() as s:
            row = EnrollmentToken(org_id=org_id, token_hash=hash_token(token),
                                  label=(label or "").strip()[:200], created_by=actor_id,
                                  expires_at=_iso_after(minutes))
            s.add(row)
            self.audit(s, org_id, "user", actor_id, "enrollment_token.created", row.id,
                       {"label": row.label, "expires_at": row.expires_at})
            s.commit()
            return {"id": row.id, "token": token, "label": row.label, "expires_at": row.expires_at}

    def enroll_device(self, payload: dict) -> dict:
        from .security import DEFAULT_POLICY, hash_token, new_token, validate_policy
        from .db import Policy
        token = (payload.get("token") or "").strip()
        device_id = (payload.get("device_id") or "").strip()
        socket_id = (payload.get("socket_id") or "").strip()
        platform = (payload.get("platform") or "").strip().lower()
        if not token or not device_id:
            raise ServiceError("Enrollment token and device_id are required.", 422)
        if len(device_id) > 200 or len(payload.get("name", "")) > 200:
            raise ServiceError("Device id or name is too long.", 422)
        if platform not in ("android", "windows", "macos", "linux", "ios"):
            raise ServiceError("Platform must be android, windows, macos, linux or ios.", 422)
        now = now_iso()
        with self.Session() as s:
            row = s.scalar(select(EnrollmentToken).where(EnrollmentToken.token_hash == hash_token(token)))
            if not row or row.used_at:
                raise ServiceError("This enrollment token is invalid or already used.", 401)
            if row.expires_at < now:
                raise ServiceError("This enrollment token has expired.", 401)
            existing = s.scalar(select(Device).where(Device.org_id == row.org_id, Device.device_id == device_id))
            if existing:
                raise ServiceError("This device id is already enrolled in this organisation.", 409)
            device_token = new_token("hx_dev")
            dev = Device(org_id=row.org_id, device_id=device_id, name=(payload.get("name") or "").strip()[:200],
                         platform=platform, os_version=str(payload.get("os_version") or "")[:120],
                         agent_version=str(payload.get("agent_version") or "")[:60],
                         public_key=str(payload.get("public_key") or "")[:4000],
                         token_hash=hash_token(device_token), last_seen_at=now)
            row.used_at = now
            s.add(dev)
            policy = s.scalar(select(Policy).where(Policy.org_id == row.org_id))
            if not policy:
                policy = Policy(org_id=row.org_id, settings=validate_policy(DEFAULT_POLICY), version=1)
                s.add(policy)
            s.flush()
            self.audit(s, row.org_id, "device", dev.id, "device.enrolled", dev.device_id,
                       {"platform": platform, "agent_version": dev.agent_version})
            s.commit()
            return {"device_id": dev.device_id, "device_token": device_token, "org_id": dev.org_id,
                    "platform": dev.platform, "policy": policy.settings, "policy_version": policy.version}

    def device_from_token(self, token: str) -> dict | None:
        from .security import hash_token
        if not token:
            return None
        with self.Session() as s:
            dev = s.scalar(select(Device).where(Device.token_hash == hash_token(token), Device.status == "active"))
            if not dev:
                return None
            out = self._device_dict(dev)
            out["id"] = dev.id
            return out

    def get_device(self, org_id: str, device_id: str) -> dict | None:
        with self.Session() as s:
            dev = s.scalar(select(Device).where(Device.org_id == org_id, Device.device_id == device_id))
            return self._device_dict(dev) if dev else None

    def list_devices(self, org_id: str, platform: str = "", min_risk: int = 0) -> list[dict]:
        with self.Session() as s:
            q = select(Device).where(Device.org_id == org_id, Device.status == "active")
            if platform:
                q = q.where(Device.platform == platform)
            if min_risk:
                q = q.where(Device.risk_score >= int(min_risk))
            rows = s.scalars(q.order_by(Device.risk_score.desc(), Device.created_at.desc())).all()
            return [self._device_dict(d) for d in rows]

    def remove_device(self, org_id: str, actor_id: str, device_id: str) -> dict | None:
        """Remove a device and stop its token. Past reports and alerts stay in the record."""
        with self.Session() as s:
            dev = s.scalar(select(Device).where(Device.org_id == org_id, Device.device_id == device_id))
            if not dev:
                return None
            dev.status = "removed"
            self.audit(s, org_id, "user", actor_id, "device.removed", dev.device_id,
                       {"name": dev.name, "platform": dev.platform})
            s.commit()
            return self._device_dict(dev)

    def _device_dict(self, d: Device) -> dict:
        return {"device_id": d.device_id, "org_id": d.org_id, "name": d.name, "platform": d.platform,
                "os_version": d.os_version, "agent_version": d.agent_version, "risk_score": d.risk_score,
                "status": d.status, "last_seen_at": d.last_seen_at, "created_at": d.created_at,
                "has_public_key": bool(d.public_key)}

    # --- reports and alerts ---
    def submit_report(self, device: dict, payload: dict) -> dict:
        from .security import risk_from_findings, role_allows
        if not isinstance(payload, dict):
            raise ServiceError("Report must be a JSON object.", 422)
        if len(json.dumps(payload)) > 4 * 1024 * 1024:
            raise ServiceError("Report is too large. Keep it under 4 MB.", 413)
        findings = payload.get("findings") or []
        if not isinstance(findings, list) or len(findings) > 500:
            raise ServiceError("findings must be a list of at most 500 items.", 422)
        clean = []
        for f in findings:
            if not isinstance(f, dict):
                raise ServiceError("Each finding must be an object.", 422)
            sev = str(f.get("severity", "low")).lower()
            if sev not in ("critical", "high", "medium", "low", "info"):
                sev = "low"
            clean.append({"severity": sev, "title": str(f.get("title", ""))[:300],
                          "detail": str(f.get("detail", ""))[:2000],
                          "code": str(f.get("code", ""))[:80]})
        risk = risk_from_findings(clean)
        now = now_iso()
        with self.Session() as s:
            dev = s.scalar(select(Device).where(Device.id == device["id"]))
            org_id = dev.org_id
            dev.last_seen_at = now
            dev.risk_score = risk
            if payload.get("agent_version"):
                dev.agent_version = str(payload["agent_version"])[:60]
            if payload.get("os_version"):
                dev.os_version = str(payload["os_version"])[:120]
            report = DeviceReport(org_id=org_id, device_id=dev.device_id,
                                  report_uid=str(payload.get("report_id") or "")[:120],
                                  payload=payload, findings=clean, risk_score=risk)
            s.add(report)
            s.flush()
            created = []
            for f in clean:
                if f["severity"] in ("critical", "high"):
                    a = Alert(org_id=org_id, device_id=dev.device_id, report_id=report.id,
                              severity=f["severity"], title=f["title"] or "Device risk finding",
                              body=f["detail"])
                    s.add(a)
                    s.flush()
                    created.append(a.id)
            self.audit(s, org_id, "device", dev.id, "report.uploaded", report.id,
                       {"device_id": dev.device_id, "risk_score": risk, "findings": len(clean)})
            s.commit()
            return {"report_id": report.id, "org_id": org_id, "device_id": dev.device_id,
                    "risk_score": risk, "alerts_created": len(created), "created_at": report.created_at}

    def list_reports(self, org_id: str, device_id: str = "") -> list[dict]:
        with self.Session() as s:
            q = select(DeviceReport).where(DeviceReport.org_id == org_id)
            if device_id:
                q = q.where(DeviceReport.device_id == device_id)
            rows = s.scalars(q.order_by(DeviceReport.created_at.desc()).limit(200)).all()
            return [self._report_dict(r) for r in rows]

    def get_report(self, org_id: str, report_id: str) -> dict | None:
        with self.Session() as s:
            r = s.scalar(select(DeviceReport).where(DeviceReport.org_id == org_id, DeviceReport.id == report_id))
            return self._report_dict(r) if r else None

    def _report_dict(self, r: DeviceReport) -> dict:
        return {"id": r.id, "org_id": r.org_id, "device_id": r.device_id, "report_uid": r.report_uid,
                "risk_score": r.risk_score, "findings": r.findings, "payload": r.payload,
                "created_at": r.created_at}

    def list_alerts(self, org_id: str, status: str = "") -> list[dict]:
        with self.Session() as s:
            q = select(Alert).where(Alert.org_id == org_id)
            if status:
                q = q.where(Alert.status == status)
            rows = s.scalars(q.order_by(Alert.created_at.desc()).limit(300)).all()
            return [self._alert_dict(a) for a in rows]

    def resolve_alert(self, org_id: str, alert_id: str, actor_id: str) -> dict | None:
        with self.Session() as s:
            a = s.scalar(select(Alert).where(Alert.org_id == org_id, Alert.id == alert_id))
            if not a:
                return None
            a.status = "resolved"
            a.resolved_at = now_iso()
            self.audit(s, org_id, "user", actor_id, "alert.resolved", a.id, {"title": a.title, "severity": a.severity})
            s.commit()
            return self._alert_dict(a)

    def delete_alert(self, org_id: str, alert_id: str, actor_id: str) -> dict | None:
        """Delete an alert from the active list. The audit log keeps a record of the delete."""
        with self.Session() as s:
            a = s.scalar(select(Alert).where(Alert.org_id == org_id, Alert.id == alert_id))
            if not a:
                return None
            out = self._alert_dict(a)
            self.audit(s, org_id, "user", actor_id, "alert.deleted", a.id,
                       {"title": a.title, "severity": a.severity, "status": a.status})
            s.delete(a)
            s.commit()
            return out

    def _alert_dict(self, a: Alert) -> dict:
        return {"id": a.id, "org_id": a.org_id, "device_id": a.device_id, "report_id": a.report_id,
                "severity": a.severity, "title": a.title, "body": a.body, "status": a.status,
                "created_at": a.created_at, "resolved_at": a.resolved_at}

    # --- audit log ---
    def list_audit(self, org_id: str, limit: int = 200, offset: int = 0) -> list[dict]:
        with self.Session() as s:
            rows = s.scalars(select(AuditLog).where(AuditLog.org_id == org_id)
                             .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
                             .limit(min(max(limit, 1), 500)).offset(max(offset, 0))).all()
            return [{"id": a.id, "org_id": a.org_id, "actor_type": a.actor_type, "actor_id": a.actor_id,
                     "action": a.action, "target": a.target, "detail": a.detail, "ip": a.ip,
                     "created_at": a.created_at} for a in rows]

    def count_audit(self, org_id: str) -> int:
        from sqlalchemy import func
        with self.Session() as s:
            return int(s.scalar(select(func.count()).select_from(AuditLog).where(AuditLog.org_id == org_id)) or 0)

    # --- integrations (Wazuh, Velociraptor, Suricata, Zeek, OpenSearch, webhook) ---
    def _int_dict(self, row: Integration) -> dict:
        return {"id": row.id, "org_id": row.org_id, "kind": row.kind, "name": row.name, "active": row.active,
                "event_count": row.event_count, "last_event_at": row.last_event_at, "last_summary": row.last_summary,
                "created_at": row.created_at}

    def create_integration(self, org_id: str, actor_id: str, name: str, kind: str, config: dict | None = None) -> dict:
        from .integrations import SUPPORTED_KINDS, validate_opensearch_config
        from .mail.manager import encrypt_config
        from .security import hash_token, new_token
        kind = (kind or "").strip().lower()
        if kind not in SUPPORTED_KINDS:
            raise ServiceError("kind must be one of: " + ", ".join(SUPPORTED_KINDS) + ".", 422)
        config = config or {}
        if not isinstance(config, dict):
            raise ServiceError("config must be an object.", 422)
        try:
            if kind == "opensearch":
                config = validate_opensearch_config(config)
            else:
                config = {k: str(v)[:500] for k, v in config.items()}
        except ValueError as exc:
            raise ServiceError(str(exc), 422)
        token = new_token("hx_int")
        with self.Session() as s:
            row = Integration(org_id=org_id, kind=kind, name=(name or kind)[:120], token_hash=hash_token(token),
                              config_enc=encrypt_config(config, self.settings.secret))
            s.add(row)
            s.flush()
            self.audit(s, org_id, "user", actor_id, "integration.created", row.id, {"kind": kind, "name": row.name})
            s.commit()
            out = self._int_dict(row)
            out["token"] = token
            return out

    def list_integrations(self, org_id: str) -> list[dict]:
        with self.Session() as s:
            rows = s.scalars(select(Integration).where(Integration.org_id == org_id, Integration.active == True)  # noqa: E712
                             .order_by(Integration.created_at.desc())).all()
            return [self._int_dict(r) for r in rows]

    def delete_integration(self, org_id: str, actor_id: str, integration_id: str) -> dict | None:
        with self.Session() as s:
            row = s.scalar(select(Integration).where(Integration.org_id == org_id, Integration.id == integration_id))
            if not row:
                return None
            row.active = False
            self.audit(s, org_id, "user", actor_id, "integration.disabled", row.id, {"kind": row.kind})
            s.commit()
            return self._int_dict(row)

    def integration_from_token(self, token: str) -> dict | None:
        from .security import hash_token
        if not token:
            return None
        with self.Session() as s:
            row = s.scalar(select(Integration).where(Integration.token_hash == hash_token(token), Integration.active == True))  # noqa: E712
            if not row:
                return None
            out = self._int_dict(row)
            out["config_enc"] = row.config_enc
            return out

    def ingest_integration(self, integration: dict, payload, actor_id: str = "", ip: str = "") -> dict:
        from .integrations import parse_payload
        events = parse_payload(integration.get("kind", ""), payload)
        org_id = integration["org_id"]
        now = now_iso()
        created = []
        with self.Session() as s:
            row = s.scalar(select(Integration).where(Integration.id == integration["id"], Integration.org_id == org_id))
            if not row or not row.active:
                raise ServiceError("Integration is disabled or not found.", 404)
            for ev in events:
                sev = ev.get("severity", "medium")
                title = (ev.get("title") or "Integration alert")[:300]
                body = "%s Target: %s Source: %s." % (ev.get("body") or "", ev.get("target") or "unknown", ev.get("source") or row.kind)
                a = Alert(org_id=org_id, device_id="", report_id="integration:" + row.id, severity=sev,
                          title=title, body=body[:4000])
                s.add(a)
                s.flush()
                created.append({"id": a.id, "severity": sev, "title": title})
            if events:
                row.event_count = int(row.event_count or 0) + len(events)
                row.last_event_at = now
                row.last_summary = (events[0].get("title") or "")[:300]
            self.audit(s, org_id, "integration" if not actor_id else "user", actor_id or row.id,
                       "integration.events_ingested", row.id,
                       {"kind": row.kind, "received": len(events), "alerts_created": len(created)}, ip=ip)
            s.commit()
        return {"integration_id": integration["id"], "kind": integration["kind"], "received": len(events),
                "alerts_created": len(created), "alerts": created}

    def scan_integration(self, org_id: str, actor_id: str, integration_id: str, limit: int = 20) -> dict:
        from .integrations import fetch_opensearch
        from .mail.manager import decrypt_config
        with self.Session() as s:
            row = s.scalar(select(Integration).where(Integration.org_id == org_id, Integration.id == integration_id, Integration.active == True))  # noqa: E712
            if not row:
                raise ServiceError("Integration not found.", 404)
            if row.kind != "opensearch":
                raise ServiceError("Only OpenSearch integrations can be pulled from the server.", 422)
            config = decrypt_config(row.config_enc, self.settings.secret)
            integration = self._int_dict(row)
        try:
            data = fetch_opensearch(config, limit)
        except Exception as exc:
            raise ServiceError("OpenSearch scan failed: %s" % str(exc)[:200], 502)
        return self.ingest_integration(integration, data, actor_id=actor_id)

    def export_org(self, org_id: str, actor_id: str, ip: str = "") -> dict:
        """Owner backup export of platform organisation data, without password hashes or secrets."""
        with self.Session() as s:
            org = s.scalar(select(Org).where(Org.id == org_id))
            if not org:
                raise ServiceError("Organisation not found.", 404)
            users = s.scalars(select(User).where(User.org_id == org_id)).all()
            devices = s.scalars(select(Device).where(Device.org_id == org_id)).all()
            reports = s.scalars(select(DeviceReport).where(DeviceReport.org_id == org_id)).all()
            alerts = s.scalars(select(Alert).where(Alert.org_id == org_id)).all()
            self.audit(s, org_id, "user", actor_id, "org.backup.exported", org_id)
            s.flush()
            audits = s.scalars(select(AuditLog).where(AuditLog.org_id == org_id)).all()
            integrations = s.scalars(select(Integration).where(Integration.org_id == org_id)).all()
            pol = s.scalar(select(Policy).where(Policy.org_id == org_id))
            s.commit()
            return {
                "version": 1, "exported_at": now_iso(),
                "org": {"id": org.id, "name": org.name, "created_at": org.created_at},
                "policy": {"settings": pol.settings if pol else {}, "version": pol.version if pol else 0},
                "users": [{"id": u.id, "email": u.email, "name": u.name, "role": u.role, "active": u.active, "created_at": u.created_at} for u in users],
                "devices": [self._device_dict(d) for d in devices],
                "reports": [self._report_dict(r) for r in reports],
                "alerts": [self._alert_dict(a) for a in alerts],
                "integrations": [{k: v for k, v in self._int_dict(i).items()} for i in integrations],
                "audit": [{"id": a.id, "actor_type": a.actor_type, "actor_id": a.actor_id, "action": a.action,
                           "target": a.target, "detail": a.detail, "ip": a.ip, "created_at": a.created_at} for a in audits],
            }

    def summary(self, org_id: str) -> dict:
        with self.Session() as s:
            devices = s.scalars(select(Device).where(Device.org_id == org_id, Device.status == "active")).all()
            alerts = s.scalars(select(Alert).where(Alert.org_id == org_id, Alert.status == "open")).all()
            return {"org_id": org_id, "devices": len(devices),
                    "high_risk": sum(1 for d in devices if d.risk_score >= 50),
                    "open_alerts": len(alerts),
                    "critical_alerts": sum(1 for a in alerts if a.severity == "critical")}

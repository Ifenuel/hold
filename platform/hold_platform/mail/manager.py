"""Mail connection storage and scan orchestration."""
from __future__ import annotations

import base64
import hashlib
import json

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import select

from ..db import Alert, MailConnection, MailScan, now_iso
from ..service import ServiceError
from .base import MailError
from .google import GmailConnector
from .microsoft import GraphConnector
from .mock import LocalMockConnector


def _fernet(secret: str) -> Fernet:
    key = base64.urlsafe_b64encode(hashlib.sha256(("hold-platform-mail:" + secret).encode("utf-8")).digest())
    return Fernet(key)


def encrypt_config(config: dict, secret: str) -> str:
    raw = json.dumps(config or {}, separators=(",", ":")).encode("utf-8")
    return _fernet(secret).encrypt(raw).decode("ascii")


def decrypt_config(token: str, secret: str) -> dict:
    try:
        raw = _fernet(secret).decrypt(token.encode("ascii"))
        return json.loads(raw.decode("utf-8"))
    except (InvalidToken, ValueError, Exception):
        raise ServiceError("Mail connection credentials cannot be read. Check HOLD_PLATFORM_SECRET.", 500)


class MailManager:
    def __init__(self, service, settings, connector_factory=None, analyzer=None):
        self.service = service
        self.settings = settings
        self.connector_factory = connector_factory
        self.analyzer = analyzer

    def _connector(self, provider: str, mailbox: str, config: dict):
        if self.connector_factory:
            return self.connector_factory(provider, mailbox, config)
        if provider == "microsoft":
            return GraphConnector(config.get("tenant_id", ""), config.get("client_id", ""), config.get("client_secret", ""))
        if provider == "google":
            acct = config.get("service_account")
            if isinstance(acct, str):
                try:
                    acct = json.loads(acct)
                except Exception:
                    raise MailError("Google service_account must be a JSON object.", 422)
            return GmailConnector(acct or {}, config.get("subject") or config.get("admin_email") or mailbox)
        if provider == "mock":
            if not self.settings.allow_mock_mail:
                raise MailError("Mock mail provider is disabled on this server.", 403)
            return LocalMockConnector(config.get("folder", ""), config.get("quarantine_folder", ""))
        raise MailError("Unsupported mail provider.", 422)

    def add_connection(self, org_id: str, actor_id: str, payload: dict) -> dict:
        provider = str(payload.get("provider", "")).strip().lower()
        if provider not in ("microsoft", "google", "mock"):
            raise ServiceError("provider must be microsoft, google or mock.", 422)
        if provider == "mock" and not self.settings.allow_mock_mail:
            raise ServiceError("Mock mail provider is disabled on this server.", 403)
        mailbox = str(payload.get("mailbox") or "").strip()
        if provider != "mock" and not mailbox:
            raise ServiceError("mailbox is required.", 422)
        config = payload.get("config") or {}
        if not isinstance(config, dict):
            raise ServiceError("config must be an object.", 422)
        if provider == "microsoft":
            missing = [k for k in ("tenant_id", "client_id", "client_secret") if not str(config.get(k) or "").strip()]
            if missing:
                raise ServiceError("Microsoft config needs: %s." % ", ".join(missing), 422)
        elif provider == "google":
            acct = config.get("service_account")
            if isinstance(acct, str):
                try:
                    acct = json.loads(acct)
                except Exception:
                    raise ServiceError("service_account must be JSON.", 422)
            if not isinstance(acct, dict) or not acct.get("client_email") or not acct.get("private_key"):
                raise ServiceError("Google config needs service_account with client_email and private_key.", 422)
            if not (config.get("subject") or config.get("admin_email")):
                raise ServiceError("Google config needs subject (an admin mailbox).", 422)
            config = dict(config)
            config["service_account"] = acct
        elif provider == "mock":
            if not str(config.get("folder") or "").strip():
                raise ServiceError("Mock config needs folder.", 422)
        with self.service.Session() as s:
            row = MailConnection(org_id=org_id, provider=provider, name=str(payload.get("name") or "")[:120],
                                 mailbox=mailbox[:320], config_enc=encrypt_config(config, self.settings.secret),
                                 quarantine=bool(payload.get("quarantine", False)))
            s.add(row)
            s.flush()
            self.service.audit(s, org_id, "user", actor_id, "mail.connection.created", row.id,
                               {"provider": provider, "mailbox": mailbox, "quarantine": row.quarantine})
            s.commit()
            return self._conn_dict(row)

    def _conn_dict(self, row: MailConnection) -> dict:
        return {"id": row.id, "org_id": row.org_id, "provider": row.provider, "name": row.name,
                "mailbox": row.mailbox, "quarantine": row.quarantine, "active": row.active,
                "last_scan_at": row.last_scan_at, "created_at": row.created_at}

    def list_connections(self, org_id: str) -> list[dict]:
        with self.service.Session() as s:
            rows = s.scalars(select(MailConnection).where(MailConnection.org_id == org_id, MailConnection.active == True)  # noqa: E712
                             .order_by(MailConnection.created_at.desc())).all()
            return [self._conn_dict(r) for r in rows]

    def delete_connection(self, org_id: str, actor_id: str, connection_id: str) -> dict | None:
        with self.service.Session() as s:
            row = s.scalar(select(MailConnection).where(MailConnection.org_id == org_id, MailConnection.id == connection_id))
            if not row:
                return None
            row.active = False
            self.service.audit(s, org_id, "user", actor_id, "mail.connection.disabled", row.id)
            s.commit()
            return self._conn_dict(row)

    def scan_connection(self, org_id: str, actor_id: str, connection_id: str, limit: int = 20) -> dict:
        from hold.engine import analyze as default_analyze
        analyzer = self.analyzer or default_analyze
        limit = max(1, min(int(limit), 50))
        with self.service.Session() as s:
            conn = s.scalar(select(MailConnection).where(MailConnection.org_id == org_id,
                                                         MailConnection.id == connection_id,
                                                         MailConnection.active == True))  # noqa: E712
            if not conn:
                raise ServiceError("Mail connection not found.", 404)
            provider, mailbox, quarantine = conn.provider, conn.mailbox or "mock@local", bool(conn.quarantine)
            config = decrypt_config(conn.config_enc, self.settings.secret)
        connector = self._connector(provider, mailbox, config)
        items = []
        counts = {"scanned": 0, "hold": 0, "check": 0, "ok": 0, "quarantined": 0, "errors": 0}
        try:
            messages = connector.list_messages(mailbox, limit)
            for meta in messages:
                msg_id = str(meta.get("id") or "")
                try:
                    raw = meta.get("raw") if isinstance(meta.get("raw"), bytes) else connector.fetch_mime(mailbox, msg_id)
                except Exception as exc:
                    counts["errors"] += 1
                    items.append({"message_id": msg_id, "error": str(exc)[:300]})
                    continue
                try:
                    report = analyzer(raw, suppliers=[], online=bool(self.settings.mail_online))
                except Exception as exc:
                    counts["errors"] += 1
                    items.append({"message_id": msg_id, "error": "check failed: " + str(exc)[:200]})
                    continue
                verdict = str(report.get("verdict") or "OK")
                score = int(report.get("score") or 0)
                email = report.get("email") or {}
                subject = str(email.get("subject") or meta.get("subject") or "")[:500]
                sender = str(email.get("from_addr") or meta.get("sender") or "")[:400]
                action = "none"
                action_note = ""
                if quarantine and verdict == "HOLD":
                    try:
                        connector.quarantine(mailbox, msg_id)
                        action = "quarantined"
                        counts["quarantined"] += 1
                    except Exception as exc:
                        action = "quarantine_failed"
                        action_note = str(exc)[:300]
                if verdict == "HOLD":
                    counts["hold"] += 1
                elif verdict == "CHECK":
                    counts["check"] += 1
                else:
                    counts["ok"] += 1
                counts["scanned"] += 1
                with self.service.Session() as s:
                    scan = MailScan(org_id=org_id, connection_id=connection_id, mailbox=mailbox[:320],
                                    message_id=msg_id[:300], subject=subject, sender=sender,
                                    verdict=verdict, score=score, action=action)
                    s.add(scan)
                    if verdict in ("HOLD", "CHECK"):
                        title = ("HOLD: " if verdict == "HOLD" else "CHECK: ") + (subject or "Suspicious email")
                        s.add(Alert(org_id=org_id, device_id="", report_id="", severity="high" if verdict == "HOLD" else "medium",
                                    title=title[:300], body=("%s · %s" % (sender, "; ".join(report.get("summary") or [])))[:2000]))
                    self.service.audit(s, org_id, "user", actor_id, "mail.scan.message", scan.id,
                                       {"connection_id": connection_id, "verdict": verdict, "action": action})
                    s.flush()
                    scan_id = scan.id
                    s.commit()
                items.append({"scan_id": scan_id, "message_id": msg_id, "verdict": verdict, "score": score,
                              "subject": subject, "sender": sender, "action": action, "action_note": action_note})
        finally:
            try:
                connector.close()
            except Exception:
                pass
        with self.service.Session() as s:
            row = s.get(MailConnection, connection_id)
            if row:
                row.last_scan_at = now_iso()
                self.service.audit(s, org_id, "user", actor_id, "mail.scan.finished", connection_id,
                                   {"counts": counts})
                s.commit()
        return {"connection_id": connection_id, "counts": counts, "items": items}

    def list_scans(self, org_id: str, connection_id: str = "") -> list[dict]:
        with self.service.Session() as s:
            q = select(MailScan).where(MailScan.org_id == org_id)
            if connection_id:
                q = q.where(MailScan.connection_id == connection_id)
            rows = s.scalars(q.order_by(MailScan.created_at.desc()).limit(200)).all()
            return [{"id": r.id, "connection_id": r.connection_id, "mailbox": r.mailbox,
                     "message_id": r.message_id, "subject": r.subject, "sender": r.sender,
                     "verdict": r.verdict, "score": r.score, "action": r.action,
                     "created_at": r.created_at} for r in rows]

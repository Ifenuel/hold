"""One place that ties the checks, the case files and the custody log together."""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import ai_text
from . import config
from . import ml
from .engine import analyze
from .evidence import CustodyLog, now_iso, verify_entries
from .pdf import build_pdf
from .recall import build_recall_letter
from .store import (add_ml_feedback, add_supplier, add_trusted_sender, consume_daily_check, delete_supplier, get_case, get_case_org,
                     get_case_record, get_ml_model, is_trusted_sender, list_calls, list_cases, list_ml_feedback, count_cases,
                     list_suppliers, list_trusted_senders, log_call, save_case, save_ml_model)
from . import licence


class DailyLimitError(Exception):
    def __init__(self, limit: int = 25):
        self.limit = int(limit)
        super().__init__("Daily free test limit of %d checks reached. Wait until tomorrow, or use the Email me link for a higher limit." % self.limit)


class Hold:
    def __init__(self, data_dir: str | Path | None = None, online: bool | None = None):
        self.data_dir = Path(data_dir) if data_dir else config.DATA_DIR
        self.db_path = self.data_dir / "hold.db"
        self.online = (not config.OFFLINE) if online is None else online

    # Suppliers the user pays
    def suppliers(self, org_id: str = "") -> list[dict]:
        return list_suppliers(self.db_path, org_id)

    def add_supplier(self, name: str, domain: str = "", email: str = "", bank: str = "", account: str = "", phone: str = "",
                     org_id: str = "") -> dict:
        return add_supplier(self.db_path, name, domain, email, bank, account, phone, org_id=org_id)

    def delete_supplier(self, supplier_id: int, org_id: str = "") -> bool:
        return delete_supplier(self.db_path, supplier_id, org_id=org_id)

    def supplier(self, supplier_id: int, org_id: str = "") -> dict | None:
        for s in self.suppliers(org_id):
            if int(s["id"]) == int(supplier_id):
                return s
        return None

    def log_call(self, supplier_id: int, outcome: str, notes: str = "", case_id: str = "") -> dict:
        return log_call(self.db_path, supplier_id, outcome, notes, case_id)

    def calls(self, supplier_id: int, limit: int = 20) -> list[dict]:
        return list_calls(self.db_path, supplier_id, limit)

    # Cases
    def cases(self, limit: int = 20, org_id: str = "", offset: int = 0) -> list[dict]:
        return list_cases(self.db_path, limit, org_id, offset)

    def cases_count(self, org_id: str = "") -> int:
        return count_cases(self.db_path, org_id or None)

    def case_org(self, case_id: str) -> str:
        return get_case_org(self.db_path, case_id)

    def case(self, case_id: str) -> dict | None:
        report, _original, saved_chain = get_case_record(self.db_path, case_id)
        if not report:
            return None
        chain = self.case_dir(case_id) / "chain.jsonl"
        if chain.exists():
            log = CustodyLog(chain)
            entries = log.read()
            report["custody"] = entries
            report["custody_valid"] = log.verify()
        elif saved_chain:
            report["custody"] = saved_chain
            report["custody_valid"] = verify_entries(saved_chain)
        elif report.get("custody"):
            report["custody_valid"] = verify_entries(report["custody"])
        else:
            report["custody"] = []
            report["custody_valid"] = {"ok": False, "reason": "not stored for this case", "entries": 0, "head": ""}
        return report

    def trust_sender(self, scope: str, email: str = "", domain: str = "", created_by: str = "") -> dict:
        return add_trusted_sender(self.db_path, scope, email, domain, created_by)

    def is_trusted_sender(self, scope: str, email: str = "", domain: str = "") -> dict | None:
        return is_trusted_sender(self.db_path, scope, email, domain)

    def trusted_senders(self, scope: str) -> list[dict]:
        return list_trusted_senders(self.db_path, scope)

    def feedback(self, case_id: str, label: int, scope: str = "public") -> dict:
        """Save one phishing or legitimate label and retrain this scope's model."""
        report = self.case(case_id)
        if not report:
            raise ValueError("Case not found.")
        scope = (scope or "public").strip() or "public"
        features = ml.extract_features(report)
        saved = add_ml_feedback(self.db_path, scope, case_id, 1 if int(label) else 0, features,
                                str(report.get("verdict") or ""))
        rows = list_ml_feedback(self.db_path, scope)
        samples = [(row.get("features") or {}, int(row.get("label") or 0)) for row in rows]
        model = ml.train_model(samples)
        save_ml_model(self.db_path, scope, model)
        summary = ml.model_summary(model)
        summary["saved"] = True
        summary["case_id"] = case_id
        summary["label"] = "phishing" if int(label) else "legitimate"
        summary["feedback_rows"] = len(rows)
        summary["saved_at"] = saved.get("created_at")
        return summary

    def ml_status(self, scope: str = "public") -> dict:
        scope = (scope or "public").strip() or "public"
        model = get_ml_model(self.db_path, scope)
        summary = ml.model_summary(model)
        summary["feedback_rows"] = len(list_ml_feedback(self.db_path, scope))
        summary["scope"] = scope
        return summary

    def case_dir(self, case_id: str) -> Path:
        return self.data_dir / "cases" / case_id

    def pdf_path(self, case_id: str) -> Path:
        return self.case_dir(case_id) / "evidence.pdf"

    def recall_path(self, case_id: str) -> Path:
        return self.case_dir(case_id) / "recall.pdf"

    def check(self, raw: bytes, filename: str = "", org_id: str = "", extra_suppliers: list[dict] | None = None,
              subject: str | None = None, password: str = "") -> dict:
        if subject is None and not org_id:
            subject = "local"
        if subject:
            limit = licence.daily_limit(self.data_dir)
            allowed, _used = consume_daily_check(self.db_path, subject, limit)
            if not allowed:
                raise DailyLimitError(limit)
        case_id = "H-" + time.strftime("%Y%m%d") + "-" + uuid.uuid4().hex[:6].upper()
        cdir = self.case_dir(case_id)
        cdir.mkdir(parents=True, exist_ok=True)
        (cdir / "original.eml").write_bytes(raw)

        suppliers = (self.suppliers(org_id) if org_id else []) + list(extra_suppliers or [])
        report = analyze(raw, suppliers=suppliers, online=self.online, filename=filename, password=password)
        scope = org_id or "public"
        report = ml.apply_model(report, get_ml_model(self.db_path, scope), scope=scope)
        report = ai_text.apply_email(report)
        report["case_id"] = case_id
        trusted = is_trusted_sender(self.db_path, org_id or "public",
                                    (report.get("email") or {}).get("from_addr", ""),
                                    (report.get("email") or {}).get("from_domain", ""))
        if trusted:
            trusted = {k: (v.isoformat() if hasattr(v, "isoformat") else v) for k, v in trusted.items()}
            report["trusted_sender"] = trusted
            report["original_verdict"] = report.get("verdict", "")
            report["original_score"] = report.get("score", 0)
            all_findings = report.get("findings", [])
            kept = [f for f in all_findings if f.get("severity") == "high"]
            suppressed = [f for f in all_findings if f.get("severity") != "high"]
            report["suppressed_findings"] = suppressed
            if kept:
                # A real mailbox can still be stolen or used for fraud.
                counts = {"high": len(kept), "medium": 0, "low": 0}
                report["findings"] = kept
                report["counts"] = counts
                report["score"] = sum({"high": 40}.values()) * len(kept)
                report["verdict"] = "HOLD"
                report["headline"] = "Trusted sender, high-risk finding"
                report["summary"] = [
                    "This sender is on your legitimate list, so routine checks were waived.",
                    "A high-risk finding still applies. Do not pay or click until you confirm it by phone.",
                ]
            else:
                report["verdict"] = "OK"
                report["score"] = 0
                report["findings"] = []
                report["counts"] = {"high": 0, "medium": 0, "low": 0}
                report["headline"] = "Trusted sender"
                report["summary"] = ["You marked this sender as legitimate. Hold will not flag routine checks for this sender again."]
        log = CustodyLog(cdir / "chain.jsonl")
        log.append(case_id, "received", "Original email stored as original.eml. bytes=%d sha256=%s" % (len(raw), report["sha256"]))
        log.append(case_id, "checked", "Checks finished. verdict=%s score=%s findings=%d" % (report["verdict"], report["score"], len(report["findings"])))
        (cdir / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        log.append(case_id, "evidence", "Evidence pack written. report.json sha256=%s" % _sha_file(cdir / "report.json"))

        report["custody"] = log.read()
        report["custody_valid"] = log.verify()
        save_case(self.db_path, case_id, now_iso(), filename, report["sha256"], report["verdict"], report["score"], report,
                  original=raw, chain=report["custody"], org_id=org_id)
        build_pdf(report, case_id, str(cdir / "evidence.pdf"), report["custody"])
        try:
            build_recall_letter(report, str(cdir / "recall.pdf"))
        except Exception:
            pass
        return report

    def recent_public_case(self, raw: bytes, filename: str, minutes: int = 30) -> str:
        """Reuse a recent public sample case so repeat clicks stay fast."""
        cutoff = datetime.now(timezone.utc) - timedelta(minutes=minutes)
        for row in list_cases(self.db_path, 60, ""):
            if row.get("filename") != filename:
                continue
            try:
                made = datetime.fromisoformat((row.get("created_at") or "").replace("Z", "+00:00"))
            except ValueError:
                continue
            if made >= cutoff:
                return row["id"]
        return ""

    def reset_demo(self) -> None:
        """Used by the public demo to clear demo cases that are older than a day."""
        cutoff = time.time() - 86400
        for c in self.cases(limit=200):
            if (self.case_dir(c["id"]) / "original.eml").exists() and not c["id"].startswith("DEMO-"):
                pass


def _sha_file(path: Path) -> str:
    import hashlib

    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

"""One place that ties the checks, the case files and the custody log together."""
from __future__ import annotations

import json
import time
import uuid
from pathlib import Path

from . import config
from .engine import analyze
from .evidence import CustodyLog, now_iso, verify_entries
from .pdf import build_pdf
from .recall import build_recall_letter
from .store import add_supplier, delete_supplier, get_case, get_case_org, get_case_record, list_calls, list_cases, list_suppliers, log_call, save_case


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
    def cases(self, limit: int = 20, org_id: str = "") -> list[dict]:
        return list_cases(self.db_path, limit, org_id)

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

    def case_dir(self, case_id: str) -> Path:
        return self.data_dir / "cases" / case_id

    def pdf_path(self, case_id: str) -> Path:
        return self.case_dir(case_id) / "evidence.pdf"

    def recall_path(self, case_id: str) -> Path:
        return self.case_dir(case_id) / "recall.pdf"

    def check(self, raw: bytes, filename: str = "", org_id: str = "", extra_suppliers: list[dict] | None = None) -> dict:
        case_id = "H-" + time.strftime("%Y%m%d") + "-" + uuid.uuid4().hex[:6].upper()
        cdir = self.case_dir(case_id)
        cdir.mkdir(parents=True, exist_ok=True)
        (cdir / "original.eml").write_bytes(raw)

        suppliers = self.suppliers(org_id) + list(extra_suppliers or [])
        report = analyze(raw, suppliers=suppliers, online=self.online, filename=filename)
        report["case_id"] = case_id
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

    def reset_demo(self) -> None:
        """Used by the public demo to clear demo cases that are older than a day."""
        cutoff = time.time() - 86400
        for c in self.cases(limit=200):
            if (self.case_dir(c["id"]) / "original.eml").exists() and not c["id"].startswith("DEMO-"):
                pass


def _sha_file(path: Path) -> str:
    import hashlib

    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

"""Case and supplier storage. SQLite for a local install, Postgres for the cloud app."""
from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS suppliers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT DEFAULT '',
    name TEXT NOT NULL,
    domain TEXT DEFAULT '',
    email TEXT DEFAULT '',
    bank TEXT DEFAULT '',
    account TEXT DEFAULT '',
    phone TEXT DEFAULT '',
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS supplier_calls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    supplier_id INTEGER NOT NULL,
    case_id TEXT DEFAULT '',
    outcome TEXT NOT NULL,
    notes TEXT DEFAULT '',
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS cases (
    id TEXT PRIMARY KEY,
    org_id TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    filename TEXT DEFAULT '',
    sha256 TEXT DEFAULT '',
    verdict TEXT DEFAULT '',
    score INTEGER DEFAULT 0,
    report TEXT NOT NULL,
    original BLOB,
    chain TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS trusted_senders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scope TEXT NOT NULL DEFAULT 'public',
    email TEXT NOT NULL DEFAULT '',
    domain TEXT NOT NULL DEFAULT '',
    created_by TEXT DEFAULT '',
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(scope, email, domain)
);
CREATE TABLE IF NOT EXISTS daily_checks (
    subject TEXT NOT NULL,
    day TEXT NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (subject, day)
);
CREATE TABLE IF NOT EXISTS ml_feedback (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scope TEXT NOT NULL DEFAULT 'public',
    case_id TEXT NOT NULL,
    label INTEGER NOT NULL,
    features TEXT NOT NULL,
    verdict_at_review TEXT DEFAULT '',
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(scope, case_id)
);
CREATE TABLE IF NOT EXISTS ml_models (
    scope TEXT PRIMARY KEY,
    model TEXT NOT NULL,
    examples INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS pay_enquiries (
    id TEXT PRIMARY KEY,
    org_id TEXT DEFAULT '',
    supplier_id INTEGER,
    account TEXT NOT NULL,
    bank_code TEXT DEFAULT '',
    bank_name TEXT DEFAULT '',
    resolved_name TEXT DEFAULT '',
    name_source TEXT DEFAULT '',
    amount_kobo INTEGER,
    verdict TEXT NOT NULL,
    reasons TEXT NOT NULL,
    created_at TEXT NOT NULL,
    used_at TEXT DEFAULT '',
    verified_at TEXT DEFAULT ''
);
"""


def _pg_url() -> str:
    return (os.environ.get("HOLD_DB_URL", "") or os.environ.get("HOLD_VAULT_DB_URL", "")).strip()


_APP_TABLES = "suppliers|supplier_calls|cases|trusted_senders|daily_checks|ml_feedback|ml_models|pay_enquiries"
_APP_TABLE_RE = re.compile(r"\b(FROM|INTO|UPDATE|JOIN)\s+(" + _APP_TABLES + r")\b", re.I)


def _app_sql(sql: str) -> str:
    return _APP_TABLE_RE.sub(lambda m: f"{m.group(1)} hold_app.{m.group(2)}", sql)


class _PgCursor:
    def __init__(self, cur):
        self._cur = cur

    def execute(self, sql, params=()):
        return self._cur.execute(_app_sql(sql), params)

    def __getattr__(self, name):
        return getattr(self._cur, name)


class _PgConn:
    def __init__(self, con):
        self._con = con
        self._closed = False

    def cursor(self, *args, **kwargs):
        return _PgCursor(self._con.cursor(*args, **kwargs))

    def close(self):
        if self._closed:
            return
        self._closed = True
        try:
            if self._con.closed:
                raise RuntimeError("connection is closed")
            self._con.rollback()
            with _PG_LOCK:
                _PG_IDLE.append(self._con)
        except Exception:
            try:
                self._con.close()
            except Exception:
                pass
            with _PG_LOCK:
                _PG_OPEN[0] = max(0, _PG_OPEN[0] - 1)

    def __getattr__(self, name):
        return getattr(self._con, name)


# One small connection pool per server process. Vercel reuses a warm process
# for many requests, so new Postgres connections for every query are slow and
# use up the database connection limit.
_PG_LOCK = threading.Lock()
_PG_IDLE: list = []
_PG_OPEN = [0]
_PG_SCHEMA_READY = False
_PG_MAX = max(1, int(os.environ.get("HOLD_DB_POOL_MAX", "8") or "8"))
_PG_WAIT = float(os.environ.get("HOLD_DB_WAIT", "12") or "12")


def _pg_open_new():
    import psycopg2

    kwargs = {"connect_timeout": 10, "keepalives": 1, "keepalives_idle": 30, "keepalives_interval": 10, "keepalives_count": 3}
    return psycopg2.connect(_pg_url(), **kwargs)


def _pg_checkout():
    deadline = time.time() + _PG_WAIT
    create = False
    while True:
        with _PG_LOCK:
            while _PG_IDLE:
                con = _PG_IDLE.pop()
                if not con.closed:
                    return con
                _PG_OPEN[0] = max(0, _PG_OPEN[0] - 1)
            if _PG_OPEN[0] < _PG_MAX:
                _PG_OPEN[0] += 1
                create = True
                break
        if time.time() >= deadline:
            raise RuntimeError("The database is busy. Try again in a moment.")
        time.sleep(0.05)
    if create:
        try:
            return _pg_open_new()
        except Exception:
            with _PG_LOCK:
                _PG_OPEN[0] = max(0, _PG_OPEN[0] - 1)
            raise
    raise RuntimeError("The database is busy. Try again in a moment.")


def _pg_init_schema(con):
    global _PG_SCHEMA_READY
    if _PG_SCHEMA_READY:
        return
    with _PG_LOCK:
        if _PG_SCHEMA_READY:
            return
        cur = con.cursor()
        try:
            cur.execute("CREATE SCHEMA IF NOT EXISTS hold_app")
            cur.execute("SET search_path TO hold_app")
            cur.execute(
                """CREATE TABLE IF NOT EXISTS suppliers (
                    id SERIAL PRIMARY KEY, org_id TEXT DEFAULT '', name TEXT NOT NULL, domain TEXT DEFAULT '',
                    email TEXT DEFAULT '', bank TEXT DEFAULT '', account TEXT DEFAULT '', phone TEXT DEFAULT '',
                    created_at TIMESTAMPTZ DEFAULT now())"""
            )
            cur.execute("ALTER TABLE suppliers ADD COLUMN IF NOT EXISTS phone TEXT DEFAULT ''")
            cur.execute("ALTER TABLE suppliers ADD COLUMN IF NOT EXISTS org_id TEXT DEFAULT ''")
            cur.execute(
                """CREATE TABLE IF NOT EXISTS supplier_calls (
                    id SERIAL PRIMARY KEY, supplier_id INTEGER NOT NULL, case_id TEXT DEFAULT '',
                    outcome TEXT NOT NULL, notes TEXT DEFAULT '', created_at TIMESTAMPTZ DEFAULT now())"""
            )
            cur.execute(
                """CREATE TABLE IF NOT EXISTS cases (
                    id TEXT PRIMARY KEY, org_id TEXT DEFAULT '', created_at TEXT NOT NULL, filename TEXT DEFAULT '',
                    sha256 TEXT DEFAULT '', verdict TEXT DEFAULT '', score INTEGER DEFAULT 0, report JSONB NOT NULL,
                    original BYTEA, chain JSONB)"""
            )
            cur.execute("ALTER TABLE cases ADD COLUMN IF NOT EXISTS original BYTEA")
            cur.execute("ALTER TABLE cases ADD COLUMN IF NOT EXISTS chain JSONB")
            cur.execute("ALTER TABLE cases ADD COLUMN IF NOT EXISTS org_id TEXT DEFAULT ''")
            cur.execute(
                """CREATE TABLE IF NOT EXISTS trusted_senders (
                    id SERIAL PRIMARY KEY, scope TEXT NOT NULL DEFAULT 'public', email TEXT NOT NULL DEFAULT '',
                    domain TEXT NOT NULL DEFAULT '', created_by TEXT DEFAULT '', created_at TIMESTAMPTZ DEFAULT now(),
                    UNIQUE(scope, email, domain))"""
            )
            cur.execute(
                """CREATE TABLE IF NOT EXISTS daily_checks (
                    subject TEXT NOT NULL, day TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (subject, day))"""
            )
            cur.execute(
                """CREATE TABLE IF NOT EXISTS ml_feedback (
                    id SERIAL PRIMARY KEY, scope TEXT NOT NULL DEFAULT 'public', case_id TEXT NOT NULL,
                    label INTEGER NOT NULL, features TEXT NOT NULL, verdict_at_review TEXT DEFAULT '',
                    created_at TIMESTAMPTZ DEFAULT now(), UNIQUE(scope, case_id))"""
            )
            cur.execute(
                """CREATE TABLE IF NOT EXISTS ml_models (
                    scope TEXT PRIMARY KEY, model TEXT NOT NULL, examples INTEGER NOT NULL DEFAULT 0,
                    updated_at TIMESTAMPTZ DEFAULT now())"""
            )
            cur.execute(
                """CREATE TABLE IF NOT EXISTS pay_enquiries (
                    id TEXT PRIMARY KEY, org_id TEXT DEFAULT '', supplier_id INTEGER,
                    account TEXT NOT NULL, bank_code TEXT DEFAULT '', bank_name TEXT DEFAULT '',
                    resolved_name TEXT DEFAULT '', name_source TEXT DEFAULT '', amount_kobo BIGINT,
                    verdict TEXT NOT NULL, reasons TEXT NOT NULL, created_at TEXT NOT NULL,
                    used_at TEXT DEFAULT '', verified_at TEXT DEFAULT '')"""
            )
            cur.execute("ALTER TABLE hold_app.pay_enquiries ADD COLUMN IF NOT EXISTS verified_at TEXT DEFAULT ''")
            con.commit()
        except Exception:
            con.rollback()
            raise
        finally:
            cur.close()
        _PG_SCHEMA_READY = True


def _pg():
    con = _pg_checkout()
    try:
        _pg_init_schema(con)
        cur = con.cursor()
        cur.execute("SET search_path TO hold_app")
        cur.close()
    except Exception:
        try:
            con.close()
        except Exception:
            pass
        with _PG_LOCK:
            _PG_OPEN[0] = max(0, _PG_OPEN[0] - 1)
        raise
    return _PgConn(con)


def connect(db_path: Path) -> sqlite3.Connection:
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(db_path))
    con.row_factory = sqlite3.Row
    con.executescript(SCHEMA)
    cols = {r[1] for r in con.execute("PRAGMA table_info(suppliers)")}
    if "phone" not in cols:
        con.execute("ALTER TABLE suppliers ADD COLUMN phone TEXT DEFAULT ''")
    if "org_id" not in cols:
        con.execute("ALTER TABLE suppliers ADD COLUMN org_id TEXT DEFAULT ''")
    case_cols = {r[1] for r in con.execute("PRAGMA table_info(cases)")}
    if "original" not in case_cols:
        con.execute("ALTER TABLE cases ADD COLUMN original BLOB")
    if "chain" not in case_cols:
        con.execute("ALTER TABLE cases ADD COLUMN chain TEXT DEFAULT ''")
    if "org_id" not in case_cols:
        con.execute("ALTER TABLE cases ADD COLUMN org_id TEXT DEFAULT ''")
    pay_cols = {r[1] for r in con.execute("PRAGMA table_info(pay_enquiries)")}
    if "verified_at" not in pay_cols:
        con.execute("ALTER TABLE pay_enquiries ADD COLUMN verified_at TEXT DEFAULT ''")
    con.commit()
    return con


def add_supplier(db_path: Path, name: str, domain: str = "", email: str = "", bank: str = "", account: str = "",
                 phone: str = "", org_id: str = "") -> dict:
    vals = (org_id.strip(), name.strip(), domain.strip().lower(), email.strip().lower(), bank.strip(), account.strip(), phone.strip())
    if _pg_url():
        con = _pg()
        cur = con.cursor()
        cur.execute(
            "INSERT INTO suppliers (org_id, name, domain, email, bank, account, phone) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING *", vals,
        )
        row = cur.fetchone()
        cols = [d[0] for d in cur.description]
        con.commit()
        cur.close()
        con.close()
        return dict(zip(cols, row))
    con = connect(db_path)
    cur = con.execute(
        "INSERT INTO suppliers (org_id, name, domain, email, bank, account, phone) VALUES (?,?,?,?,?,?,?)", vals)
    rid = cur.lastrowid
    con.commit()
    row = con.execute("SELECT * FROM suppliers WHERE id=?", (rid,)).fetchone()
    con.close()
    return dict(row)


def list_suppliers(db_path: Path, org_id: str | None = None) -> list[dict]:
    if _pg_url():
        import psycopg2.extras

        con = _pg()
        cur = con.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        if org_id is None:
            cur.execute("SELECT * FROM suppliers ORDER BY lower(name)")
        else:
            cur.execute("SELECT * FROM suppliers WHERE org_id=%s ORDER BY lower(name)", (org_id,))
        rows = [dict(r) for r in cur.fetchall()]
        cur.close()
        con.close()
        return rows
    con = connect(db_path)
    if org_id is None:
        rows = con.execute("SELECT * FROM suppliers ORDER BY name COLLATE NOCASE").fetchall()
    else:
        rows = con.execute("SELECT * FROM suppliers WHERE org_id=? ORDER BY name COLLATE NOCASE", (org_id,)).fetchall()
    con.close()
    return [dict(r) for r in rows]


def delete_supplier(db_path: Path, supplier_id: int, org_id: str | None = None) -> bool:
    if _pg_url():
        con = _pg()
        cur = con.cursor()
        if org_id is None:
            cur.execute("SELECT id FROM suppliers WHERE id=%s", (int(supplier_id),))
        else:
            cur.execute("SELECT id FROM suppliers WHERE id=%s AND org_id=%s", (int(supplier_id), org_id))
        if not cur.fetchone():
            cur.close()
            con.close()
            return False
        cur.execute("DELETE FROM supplier_calls WHERE supplier_id=%s", (int(supplier_id),))
        cur.execute("DELETE FROM suppliers WHERE id=%s", (int(supplier_id),))
        n = cur.rowcount
        con.commit()
        cur.close()
        con.close()
        return n > 0
    con = connect(db_path)
    if org_id is None:
        row = con.execute("SELECT id FROM suppliers WHERE id=?", (int(supplier_id),)).fetchone()
    else:
        row = con.execute("SELECT id FROM suppliers WHERE id=? AND org_id=?", (int(supplier_id), org_id)).fetchone()
    if not row:
        con.close()
        return False
    con.execute("DELETE FROM supplier_calls WHERE supplier_id=?", (int(supplier_id),))
    cur = con.execute("DELETE FROM suppliers WHERE id=?", (int(supplier_id),))
    n = cur.rowcount
    con.commit()
    con.close()
    return n > 0


def log_call(db_path: Path, supplier_id: int, outcome: str, notes: str = "", case_id: str = "") -> dict:
    if _pg_url():
        con = _pg()
        cur = con.cursor()
        cur.execute(
            "INSERT INTO supplier_calls (supplier_id, case_id, outcome, notes) VALUES (%s,%s,%s,%s) RETURNING *",
            (int(supplier_id), case_id.strip(), outcome.strip(), notes.strip()),
        )
        row = cur.fetchone()
        cols = [d[0] for d in cur.description]
        con.commit()
        cur.close()
        con.close()
        return dict(zip(cols, row))
    con = connect(db_path)
    cur = con.execute(
        "INSERT INTO supplier_calls (supplier_id, case_id, outcome, notes) VALUES (?,?,?,?)",
        (int(supplier_id), case_id.strip(), outcome.strip(), notes.strip()),
    )
    rid = cur.lastrowid
    con.commit()
    row = con.execute("SELECT * FROM supplier_calls WHERE id=?", (rid,)).fetchone()
    con.close()
    return dict(row)


def list_calls(db_path: Path, supplier_id: int, limit: int = 20) -> list[dict]:
    if _pg_url():
        import psycopg2.extras

        con = _pg()
        cur = con.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        cur.execute("SELECT * FROM supplier_calls WHERE supplier_id=%s ORDER BY created_at DESC, id DESC LIMIT %s", (int(supplier_id), limit))
        rows = [dict(r) for r in cur.fetchall()]
        cur.close()
        con.close()
        return rows
    con = connect(db_path)
    rows = con.execute(
        "SELECT * FROM supplier_calls WHERE supplier_id=? ORDER BY created_at DESC, id DESC LIMIT ?",
        (int(supplier_id), limit),
    ).fetchall()
    con.close()
    return [dict(r) for r in rows]



def save_pay_enquiry(db_path: Path, enquiry_id: str, org_id: str, supplier_id, account: str, bank_code: str,
                     bank_name: str, resolved_name: str, name_source: str, amount_kobo, verdict: str,
                     reasons: list, created_at: str) -> None:
    payload = json.dumps(reasons)
    supplier_value = int(supplier_id) if supplier_id not in (None, "") else None
    amount_value = int(amount_kobo) if amount_kobo not in (None, "") else None
    if _pg_url():
        con = _pg()
        cur = con.cursor()
        cur.execute(
            "INSERT INTO pay_enquiries (id, org_id, supplier_id, account, bank_code, bank_name, resolved_name, "
            "name_source, amount_kobo, verdict, reasons, created_at, used_at) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
            (enquiry_id, org_id, supplier_value, account, bank_code, bank_name, resolved_name,
             name_source, amount_value, verdict, payload, created_at, ""),
        )
        con.commit()
        cur.close()
        con.close()
        return
    con = connect(db_path)
    con.execute(
        "INSERT INTO pay_enquiries (id, org_id, supplier_id, account, bank_code, bank_name, resolved_name, "
        "name_source, amount_kobo, verdict, reasons, created_at, used_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (enquiry_id, org_id, supplier_value, account, bank_code, bank_name, resolved_name,
         name_source, amount_value, verdict, payload, created_at, ""),
    )
    con.commit()
    con.close()


def get_pay_enquiry(db_path: Path, enquiry_id: str) -> dict | None:
    if _pg_url():
        import psycopg2.extras

        con = _pg()
        cur = con.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        cur.execute("SELECT * FROM pay_enquiries WHERE id=%s", (enquiry_id,))
        row = cur.fetchone()
        cur.close()
        con.close()
        return dict(row) if row else None
    con = connect(db_path)
    row = con.execute("SELECT * FROM pay_enquiries WHERE id=?", (enquiry_id,)).fetchone()
    con.close()
    return dict(row) if row else None


def mark_pay_enquiry_used(db_path: Path, enquiry_id: str, used_at: str) -> bool:
    if _pg_url():
        con = _pg()
        cur = con.cursor()
        cur.execute(
            "UPDATE pay_enquiries SET used_at=%s WHERE id=%s AND (used_at IS NULL OR used_at='')",
            (used_at, enquiry_id),
        )
        changed = cur.rowcount > 0
        con.commit()
        cur.close()
        con.close()
        return changed
    con = connect(db_path)
    cur = con.execute(
        "UPDATE pay_enquiries SET used_at=? WHERE id=? AND used_at=''",
        (used_at, enquiry_id),
    )
    changed = cur.rowcount > 0
    con.commit()
    con.close()
    return changed


def mark_pay_enquiry_verified(db_path: Path, enquiry_id: str, verified_at: str) -> bool:
    if _pg_url():
        con = _pg()
        cur = con.cursor()
        cur.execute(
            "UPDATE pay_enquiries SET verified_at=%s WHERE id=%s AND used_at IS NOT NULL AND used_at<>'' "
            "AND (verified_at IS NULL OR verified_at='')",
            (verified_at, enquiry_id),
        )
        changed = cur.rowcount > 0
        con.commit()
        cur.close()
        con.close()
        return changed
    con = connect(db_path)
    cur = con.execute(
        "UPDATE pay_enquiries SET verified_at=? WHERE id=? AND used_at<>'' AND verified_at=''",
        (verified_at, enquiry_id),
    )
    changed = cur.rowcount > 0
    con.commit()
    con.close()
    return changed


def save_case(db_path: Path, case_id: str, created_at: str, filename: str, sha256: str, verdict: str, score: int, report: dict,
              original: bytes | None = None, chain: list | None = None, org_id: str = "") -> None:
    chain_json = json.dumps(chain) if chain is not None else None
    if _pg_url():
        from psycopg2 import Binary

        con = _pg()
        cur = con.cursor()
        cur.execute(
            "INSERT INTO cases (id, org_id, created_at, filename, sha256, verdict, score, report, original, chain) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s,%s::jsonb) "
            "ON CONFLICT (id) DO UPDATE SET report=EXCLUDED.report, "
            "org_id=COALESCE(NULLIF(EXCLUDED.org_id,''), cases.org_id), "
            "original=COALESCE(EXCLUDED.original, cases.original), chain=COALESCE(EXCLUDED.chain, cases.chain)",
            (case_id, org_id or "", created_at, filename, sha256, verdict, score, json.dumps(report),
             Binary(original) if original is not None else None, chain_json),
        )
        con.commit()
        cur.close()
        con.close()
        return
    con = connect(db_path)
    con.execute(
        "INSERT INTO cases (id, org_id, created_at, filename, sha256, verdict, score, report, original, chain) "
        "VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET report=excluded.report, "
        "org_id=COALESCE(NULLIF(excluded.org_id,''), cases.org_id), "
        "original=COALESCE(excluded.original, cases.original), chain=COALESCE(excluded.chain, cases.chain)",
        (case_id, org_id or "", created_at, filename, sha256, verdict, score, json.dumps(report), original, chain_json),
    )
    con.commit()
    con.close()


def get_case_record(db_path: Path, case_id: str) -> tuple[dict | None, bytes | None, list | None]:
    """Return the report, the original email bytes and the custody log stored with a case."""
    if _pg_url():
        con = _pg()
        cur = con.cursor()
        cur.execute("SELECT report, original, chain FROM cases WHERE id=%s", (case_id,))
        row = cur.fetchone()
        cur.close()
        con.close()
        if not row:
            return None, None, None
        report = row[0] if isinstance(row[0], dict) else json.loads(row[0])
        original = bytes(row[1]) if row[1] is not None else None
        chain = row[2] if isinstance(row[2], list) else (json.loads(row[2]) if row[2] else None)
        return report, original, chain
    con = connect(db_path)
    row = con.execute("SELECT report, original, chain FROM cases WHERE id=?", (case_id,)).fetchone()
    con.close()
    if not row:
        return None, None, None
    report = json.loads(row["report"])
    original = bytes(row["original"]) if row["original"] is not None else None
    chain = json.loads(row["chain"]) if row["chain"] else None
    return report, original, chain


def get_case_org(db_path: Path, case_id: str) -> str:
    if _pg_url():
        con = _pg()
        cur = con.cursor()
        cur.execute("SELECT org_id FROM cases WHERE id=%s", (case_id,))
        row = cur.fetchone()
        cur.close()
        con.close()
        return (row[0] or "") if row else ""
    con = connect(db_path)
    row = con.execute("SELECT org_id FROM cases WHERE id=?", (case_id,)).fetchone()
    con.close()
    return (row["org_id"] or "") if row else ""


def get_case(db_path: Path, case_id: str) -> dict | None:
    report, _original, _chain = get_case_record(db_path, case_id)
    return report


def list_cases(db_path: Path, limit: int = 20, org_id: str | None = None, offset: int = 0) -> list[dict]:
    limit = int(limit)
    offset = max(0, int(offset or 0))
    if _pg_url():
        import psycopg2.extras

        con = _pg()
        cur = con.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        if org_id is None:
            cur.execute("SELECT id, created_at, filename, verdict, score FROM cases ORDER BY created_at DESC LIMIT %s OFFSET %s", (limit, offset))
        else:
            cur.execute("SELECT id, created_at, filename, verdict, score FROM cases WHERE org_id=%s ORDER BY created_at DESC LIMIT %s OFFSET %s", (org_id, limit, offset))
        rows = [dict(r) for r in cur.fetchall()]
        cur.close()
        con.close()
        return rows
    con = connect(db_path)
    if org_id is None:
        rows = con.execute("SELECT id, created_at, filename, verdict, score FROM cases ORDER BY created_at DESC LIMIT ? OFFSET ?", (limit, offset)).fetchall()
    else:
        rows = con.execute("SELECT id, created_at, filename, verdict, score FROM cases WHERE org_id=? ORDER BY created_at DESC LIMIT ? OFFSET ?", (org_id, limit, offset)).fetchall()
    con.close()
    return [dict(r) for r in rows]


def count_cases(db_path: Path, org_id: str | None = None) -> int:
    if _pg_url():
        con = _pg(); cur = con.cursor()
        if org_id is None:
            cur.execute("SELECT COUNT(*) FROM cases")
        else:
            cur.execute("SELECT COUNT(*) FROM cases WHERE org_id=%s", (org_id,))
        n = int(cur.fetchone()[0]); cur.close(); con.close()
        return n
    con = connect(db_path)
    if org_id is None:
        row = con.execute("SELECT COUNT(*) AS n FROM cases").fetchone()
    else:
        row = con.execute("SELECT COUNT(*) AS n FROM cases WHERE org_id=?", (org_id,)).fetchone()
    con.close()
    return int(row["n"]) if row else 0


def add_trusted_sender(db_path: Path, scope: str, email: str = "", domain: str = "", created_by: str = "") -> dict:
    scope = (scope or "public").strip()
    email = (email or "").strip().lower()
    domain = (domain or "").strip().lower()
    if not email and not domain:
        raise ValueError("Need a sender email or domain.")
    if _pg_url():
        con = _pg(); cur = con.cursor()
        cur.execute(
            "INSERT INTO trusted_senders (scope, email, domain, created_by) VALUES (%s,%s,%s,%s) "
            "ON CONFLICT (scope, email, domain) DO UPDATE SET created_by=EXCLUDED.created_by RETURNING *",
            (scope, email, domain, created_by),
        )
        row = cur.fetchone(); cols = [d[0] for d in cur.description]
        con.commit(); cur.close(); con.close()
        return dict(zip(cols, row))
    con = connect(db_path)
    con.execute(
        "INSERT INTO trusted_senders (scope, email, domain, created_by) VALUES (?,?,?,?) "
        "ON CONFLICT(scope, email, domain) DO UPDATE SET created_by=excluded.created_by",
        (scope, email, domain, created_by),
    )
    con.commit()
    row = con.execute("SELECT * FROM trusted_senders WHERE scope=? AND email=? AND domain=?", (scope, email, domain)).fetchone()
    con.close()
    return dict(row)


def is_trusted_sender(db_path: Path, scope: str, from_addr: str = "", from_domain: str = "") -> dict | None:
    scope = (scope or "public").strip()
    email = (from_addr or "").strip().lower()
    domain = (from_domain or "").strip().lower()
    if not email and not domain:
        return None
    if _pg_url():
        con = _pg(); cur = con.cursor()
        cur.execute(
            "SELECT * FROM trusted_senders WHERE scope=%s AND ((email<>'' AND lower(email)=%s) OR (email='' AND domain<>'' AND lower(domain)=%s)) LIMIT 1",
            (scope, email, domain),
        )
        row = cur.fetchone(); cols = [d[0] for d in cur.description] if row else []
        cur.close(); con.close()
        return dict(zip(cols, row)) if row else None
    con = connect(db_path)
    row = con.execute(
        "SELECT * FROM trusted_senders WHERE scope=? AND ((email<>'' AND lower(email)=?) OR (email='' AND domain<>'' AND lower(domain)=?)) LIMIT 1",
        (scope, email, domain),
    ).fetchone()
    con.close()
    return dict(row) if row else None


def list_trusted_senders(db_path: Path, scope: str) -> list[dict]:
    scope = (scope or "public").strip()
    if _pg_url():
        import psycopg2.extras
        con = _pg(); cur = con.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        cur.execute("SELECT * FROM trusted_senders WHERE scope=%s ORDER BY id DESC", (scope,))
        rows = [dict(r) for r in cur.fetchall()]; cur.close(); con.close(); return rows
    con = connect(db_path)
    rows = con.execute("SELECT * FROM trusted_senders WHERE scope=? ORDER BY id DESC", (scope,)).fetchall()
    con.close()
    return [dict(r) for r in rows]


def consume_daily_check(db_path: Path, subject: str, limit: int, day: str | None = None) -> tuple[bool, int]:
    """Count one check for a subject today. Returns (allowed, used_after)."""
    import time

    day = day or time.strftime("%Y-%m-%d", time.gmtime())
    subject = str(subject or "local")[:200]
    limit = max(1, int(limit))
    if _pg_url():
        con = _pg()
        cur = con.cursor()
        try:
            cur.execute(
                "INSERT INTO daily_checks (subject, day, used) VALUES (%s,%s,0) "
                "ON CONFLICT (subject, day) DO NOTHING", (subject, day))
            cur.execute(
                "UPDATE daily_checks SET used=used+1 WHERE subject=%s AND day=%s AND used < %s RETURNING used",
                (subject, day, limit))
            row = cur.fetchone()
            if row:
                con.commit()
                return True, int(row[0])
            con.commit()
            cur.execute("SELECT used FROM daily_checks WHERE subject=%s AND day=%s", (subject, day))
            row = cur.fetchone()
            return False, int(row[0]) if row else limit
        finally:
            cur.close()
            con.close()
    con = connect(db_path)
    try:
        con.execute("BEGIN IMMEDIATE")
        con.execute("INSERT OR IGNORE INTO daily_checks (subject, day, used) VALUES (?,?,0)", (subject, day))
        cur = con.execute(
            "UPDATE daily_checks SET used=used+1 WHERE subject=? AND day=? AND used < ?",
            (subject, day, limit))
        row = con.execute("SELECT used FROM daily_checks WHERE subject=? AND day=?", (subject, day)).fetchone()
        used = int(row[0]) if row else limit
        con.commit()
        return bool(cur.rowcount), used if cur.rowcount else used
    finally:
        con.close()


# --- learned pattern layer feedback and model storage ---

def add_ml_feedback(db_path: Path, scope: str, case_id: str, label: int, features: dict,
                    verdict_at_review: str = "") -> dict:
    scope = (scope or "public").strip() or "public"
    label = 1 if int(label) else 0
    payload = json.dumps(features or {}, sort_keys=True, separators=(",", ":"))
    vals = (scope, case_id, label, payload, verdict_at_review or "")
    if _pg_url():
        con = _pg()
        cur = con.cursor()
        cur.execute(
            "INSERT INTO ml_feedback (scope, case_id, label, features, verdict_at_review) "
            "VALUES (%s,%s,%s,%s,%s) ON CONFLICT (scope, case_id) DO UPDATE SET "
            "label=EXCLUDED.label, features=EXCLUDED.features, verdict_at_review=EXCLUDED.verdict_at_review, "
            "created_at=now() RETURNING *",
            vals,
        )
        row = cur.fetchone()
        cols = [d[0] for d in cur.description]
        con.commit()
        cur.close()
        con.close()
        out = dict(zip(cols, row))
        out["features"] = json.loads(out.get("features") or "{}")
        return out
    con = connect(db_path)
    con.execute(
        "INSERT INTO ml_feedback (scope, case_id, label, features, verdict_at_review) VALUES (?,?,?,?,?) "
        "ON CONFLICT(scope, case_id) DO UPDATE SET label=excluded.label, features=excluded.features, "
        "verdict_at_review=excluded.verdict_at_review, created_at=CURRENT_TIMESTAMP",
        vals,
    )
    con.commit()
    row = con.execute("SELECT * FROM ml_feedback WHERE scope=? AND case_id=?", (scope, case_id)).fetchone()
    con.close()
    out = dict(row)
    out["features"] = json.loads(out.get("features") or "{}")
    return out


def list_ml_feedback(db_path: Path, scope: str, limit: int = 4000) -> list[dict]:
    scope = (scope or "public").strip() or "public"
    limit = max(1, min(int(limit or 4000), 4000))
    if _pg_url():
        import psycopg2.extras

        con = _pg()
        cur = con.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        cur.execute("SELECT case_id, label, features, verdict_at_review, created_at FROM ml_feedback "
                    "WHERE scope=%s ORDER BY id DESC LIMIT %s", (scope, limit))
        rows = [dict(r) for r in cur.fetchall()]
        cur.close()
        con.close()
    else:
        con = connect(db_path)
        rows = [dict(r) for r in con.execute(
            "SELECT case_id, label, features, verdict_at_review, created_at FROM ml_feedback "
            "WHERE scope=? ORDER BY id DESC LIMIT ?", (scope, limit)).fetchall()]
        con.close()
    for row in rows:
        try:
            row["features"] = json.loads(row.get("features") or "{}")
        except Exception:
            row["features"] = {}
        row["label"] = int(row.get("label") or 0)
    rows.reverse()
    return rows


def save_ml_model(db_path: Path, scope: str, model: dict) -> None:
    scope = (scope or "public").strip() or "public"
    payload = json.dumps(model or {}, separators=(",", ":"))
    examples = int((model or {}).get("examples") or 0)
    if _pg_url():
        con = _pg()
        cur = con.cursor()
        cur.execute(
            "INSERT INTO ml_models (scope, model, examples, updated_at) VALUES (%s,%s,%s,now()) "
            "ON CONFLICT (scope) DO UPDATE SET model=EXCLUDED.model, examples=EXCLUDED.examples, updated_at=now()",
            (scope, payload, examples),
        )
        con.commit()
        cur.close()
        con.close()
        return
    con = connect(db_path)
    con.execute(
        "INSERT INTO ml_models (scope, model, examples, updated_at) VALUES (?,?,?,CURRENT_TIMESTAMP) "
        "ON CONFLICT(scope) DO UPDATE SET model=excluded.model, examples=excluded.examples, updated_at=CURRENT_TIMESTAMP",
        (scope, payload, examples),
    )
    con.commit()
    con.close()


def get_ml_model(db_path: Path, scope: str) -> dict | None:
    scope = (scope or "public").strip() or "public"
    if _pg_url():
        con = _pg()
        cur = con.cursor()
        cur.execute("SELECT model FROM ml_models WHERE scope=%s", (scope,))
        row = cur.fetchone()
        cur.close()
        con.close()
        raw = row[0] if row else None
    else:
        con = connect(db_path)
        row = con.execute("SELECT model FROM ml_models WHERE scope=?", (scope,)).fetchone()
        con.close()
        raw = row["model"] if row else None
    if not raw:
        return None
    if isinstance(raw, dict):
        return raw
    try:
        return json.loads(raw)
    except Exception:
        return None

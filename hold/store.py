"""Local SQLite: the suppliers you pay, the calls you made to verify them, and the cases you have checked."""
from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS suppliers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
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
    created_at TEXT NOT NULL,
    filename TEXT DEFAULT '',
    sha256 TEXT DEFAULT '',
    verdict TEXT DEFAULT '',
    score INTEGER DEFAULT 0,
    report TEXT NOT NULL
);
"""


def _pg_url() -> str:
    return os.environ.get("HOLD_DB_URL", "").strip()


def _pg():
    import psycopg2

    con = psycopg2.connect(_pg_url(), connect_timeout=10)
    cur = con.cursor()
    cur.execute("CREATE SCHEMA IF NOT EXISTS hold_app")
    cur.execute("SET search_path TO hold_app")
    cur.execute(
        """CREATE TABLE IF NOT EXISTS suppliers (
            id SERIAL PRIMARY KEY, name TEXT NOT NULL, domain TEXT DEFAULT '', email TEXT DEFAULT '',
            bank TEXT DEFAULT '', account TEXT DEFAULT '', phone TEXT DEFAULT '',
            created_at TIMESTAMPTZ DEFAULT now())"""
    )
    cur.execute("ALTER TABLE suppliers ADD COLUMN IF NOT EXISTS phone TEXT DEFAULT ''")
    cur.execute(
        """CREATE TABLE IF NOT EXISTS supplier_calls (
            id SERIAL PRIMARY KEY, supplier_id INTEGER NOT NULL, case_id TEXT DEFAULT '',
            outcome TEXT NOT NULL, notes TEXT DEFAULT '', created_at TIMESTAMPTZ DEFAULT now())"""
    )
    cur.execute(
        """CREATE TABLE IF NOT EXISTS cases (
            id TEXT PRIMARY KEY, created_at TEXT NOT NULL, filename TEXT DEFAULT '', sha256 TEXT DEFAULT '',
            verdict TEXT DEFAULT '', score INTEGER DEFAULT 0, report JSONB NOT NULL)"""
    )
    con.commit()
    cur.close()
    return con


def connect(db_path: Path) -> sqlite3.Connection:
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(db_path))
    con.row_factory = sqlite3.Row
    con.executescript(SCHEMA)
    cols = {r[1] for r in con.execute("PRAGMA table_info(suppliers)")}
    if "phone" not in cols:
        con.execute("ALTER TABLE suppliers ADD COLUMN phone TEXT DEFAULT ''")
        con.commit()
    return con


def add_supplier(db_path: Path, name: str, domain: str = "", email: str = "", bank: str = "", account: str = "", phone: str = "") -> dict:
    if _pg_url():
        con = _pg()
        cur = con.cursor()
        cur.execute(
            "INSERT INTO suppliers (name, domain, email, bank, account, phone) VALUES (%s,%s,%s,%s,%s,%s) RETURNING *",
            (name.strip(), domain.strip().lower(), email.strip().lower(), bank.strip(), account.strip(), phone.strip()),
        )
        row = cur.fetchone()
        cols = [d[0] for d in cur.description]
        con.commit()
        cur.close()
        con.close()
        return dict(zip(cols, row))
    con = connect(db_path)
    cur = con.execute(
        "INSERT INTO suppliers (name, domain, email, bank, account, phone) VALUES (?,?,?,?,?,?)",
        (name.strip(), domain.strip().lower(), email.strip().lower(), bank.strip(), account.strip(), phone.strip()),
    )
    rid = cur.lastrowid
    con.commit()
    row = con.execute("SELECT * FROM suppliers WHERE id=?", (rid,)).fetchone()
    con.close()
    return dict(row)


def list_suppliers(db_path: Path) -> list[dict]:
    if _pg_url():
        import psycopg2.extras

        con = _pg()
        cur = con.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        cur.execute("SELECT * FROM suppliers ORDER BY lower(name)")
        rows = [dict(r) for r in cur.fetchall()]
        cur.close()
        con.close()
        return rows
    con = connect(db_path)
    rows = con.execute("SELECT * FROM suppliers ORDER BY name COLLATE NOCASE").fetchall()
    con.close()
    return [dict(r) for r in rows]


def delete_supplier(db_path: Path, supplier_id: int) -> bool:
    if _pg_url():
        con = _pg()
        cur = con.cursor()
        cur.execute("DELETE FROM supplier_calls WHERE supplier_id=%s", (supplier_id,))
        cur.execute("DELETE FROM suppliers WHERE id=%s", (supplier_id,))
        n = cur.rowcount
        con.commit()
        cur.close()
        con.close()
        return n > 0
    con = connect(db_path)
    con.execute("DELETE FROM supplier_calls WHERE supplier_id=?", (supplier_id,))
    cur = con.execute("DELETE FROM suppliers WHERE id=?", (supplier_id,))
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


def save_case(db_path: Path, case_id: str, created_at: str, filename: str, sha256: str, verdict: str, score: int, report: dict) -> None:
    if _pg_url():
        con = _pg()
        cur = con.cursor()
        cur.execute(
            "INSERT INTO cases (id, created_at, filename, sha256, verdict, score, report) VALUES (%s,%s,%s,%s,%s,%s,%s::jsonb) ON CONFLICT (id) DO UPDATE SET report=EXCLUDED.report",
            (case_id, created_at, filename, sha256, verdict, score, json.dumps(report)),
        )
        con.commit()
        cur.close()
        con.close()
        return
    con = connect(db_path)
    con.execute(
        "INSERT OR REPLACE INTO cases (id, created_at, filename, sha256, verdict, score, report) VALUES (?,?,?,?,?,?,?)",
        (case_id, created_at, filename, sha256, verdict, score, json.dumps(report)),
    )
    con.commit()
    con.close()


def get_case(db_path: Path, case_id: str) -> dict | None:
    if _pg_url():
        con = _pg()
        cur = con.cursor()
        cur.execute("SELECT report FROM cases WHERE id=%s", (case_id,))
        row = cur.fetchone()
        cur.close()
        con.close()
        if not row:
            return None
        return row[0] if isinstance(row[0], dict) else json.loads(row[0])
    con = connect(db_path)
    row = con.execute("SELECT report FROM cases WHERE id=?", (case_id,)).fetchone()
    con.close()
    return json.loads(row["report"]) if row else None


def list_cases(db_path: Path, limit: int = 20) -> list[dict]:
    if _pg_url():
        import psycopg2.extras

        con = _pg()
        cur = con.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        cur.execute("SELECT id, created_at, filename, verdict, score FROM cases ORDER BY created_at DESC LIMIT %s", (limit,))
        rows = [dict(r) for r in cur.fetchall()]
        cur.close()
        con.close()
        return rows
    con = connect(db_path)
    rows = con.execute("SELECT id, created_at, filename, verdict, score FROM cases ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    con.close()
    return [dict(r) for r in rows]

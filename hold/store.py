"""Local SQLite: the suppliers you pay, and the cases you have checked."""
from __future__ import annotations

import json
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


def connect(db_path: Path) -> sqlite3.Connection:
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(db_path))
    con.row_factory = sqlite3.Row
    con.executescript(SCHEMA)
    return con


def add_supplier(db_path: Path, name: str, domain: str = "", email: str = "", bank: str = "", account: str = "") -> dict:
    con = connect(db_path)
    cur = con.execute(
        "INSERT INTO suppliers (name, domain, email, bank, account) VALUES (?,?,?,?,?)",
        (name.strip(), domain.strip().lower(), email.strip().lower(), bank.strip(), account.strip()),
    )
    rid = cur.lastrowid
    con.commit()
    row = con.execute("SELECT * FROM suppliers WHERE id=?", (rid,)).fetchone()
    con.close()
    return dict(row)


def list_suppliers(db_path: Path) -> list[dict]:
    con = connect(db_path)
    rows = con.execute("SELECT * FROM suppliers ORDER BY name COLLATE NOCASE").fetchall()
    con.close()
    return [dict(r) for r in rows]


def delete_supplier(db_path: Path, supplier_id: int) -> bool:
    con = connect(db_path)
    cur = con.execute("DELETE FROM suppliers WHERE id=?", (supplier_id,))
    con.commit()
    con.close()
    return cur.rowcount > 0


def save_case(db_path: Path, case_id: str, created_at: str, filename: str, sha256: str, verdict: str, score: int, report: dict) -> None:
    con = connect(db_path)
    con.execute(
        "INSERT OR REPLACE INTO cases (id, created_at, filename, sha256, verdict, score, report) VALUES (?,?,?,?,?,?,?)",
        (case_id, created_at, filename, sha256, verdict, score, json.dumps(report)),
    )
    con.commit()
    con.close()


def get_case(db_path: Path, case_id: str) -> dict | None:
    con = connect(db_path)
    row = con.execute("SELECT report FROM cases WHERE id=?", (case_id,)).fetchone()
    con.close()
    return json.loads(row["report"]) if row else None


def list_cases(db_path: Path, limit: int = 20) -> list[dict]:
    con = connect(db_path)
    rows = con.execute("SELECT id, created_at, filename, verdict, score FROM cases ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    con.close()
    return [dict(r) for r in rows]

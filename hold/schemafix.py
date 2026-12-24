"""Add columns that an older cases table is missing, so workspace pages can load."""
from __future__ import annotations

CASES_COLUMNS = (("id", "TEXT"), ("created_at", "TEXT DEFAULT ''"), ("filename", "TEXT DEFAULT ''"),
                 ("sha256", "TEXT DEFAULT ''"), ("verdict", "TEXT DEFAULT ''"), ("score", "INTEGER DEFAULT 0"),
                 ("report", "JSONB"), ("original", "BYTEA"), ("chain", "JSONB"), ("org_id", "TEXT DEFAULT ''"))


def ensure_schema() -> list[str]:
    from . import store

    if not store._pg_url():
        return []
    con = store._pg()
    added: list[str] = []
    try:
        cur = con.cursor()
        cur.execute(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_schema='hold_app' AND table_name='cases'"
        )
        have = {row[0] for row in cur.fetchall()}
        for col, ddl in CASES_COLUMNS:
            if col not in have:
                cur.execute("ALTER TABLE hold_app.cases ADD COLUMN IF NOT EXISTS %s %s" % (col, ddl))
                added.append(col)
        if added:
            con.commit()
            print("hold: added missing cases columns: %s" % ", ".join(added))
        cur.close()
    finally:
        con.close()
    return added

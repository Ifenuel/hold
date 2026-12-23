"""Cloud team workspace for Hold: organisations, members, API keys, watches, alerts and plans."""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import time
import urllib.parse
import urllib.request
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import licence, mailer

PLANS = {
    "free": {"name": "Free", "price": "$0", "checks": 25, "members": 2, "suppliers": 3, "watches": 1, "api_keys": 1},
    "team": {"name": "Team", "price": "$49 / month", "checks": 1000, "members": 10, "suppliers": 50, "watches": 10, "api_keys": 5},
    "bank": {"name": "Bank", "price": "Custom", "checks": 25000, "members": 50, "suppliers": 500, "watches": 50, "api_keys": 20},
}
ROLES = ("owner", "admin", "analyst", "viewer")
WRITE_ROLES = ("owner", "admin", "analyst")
MANAGE_ROLES = ("owner", "admin")

SQLITE_SCHEMA = """
CREATE TABLE IF NOT EXISTS orgs (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT DEFAULT '', plan TEXT DEFAULT 'free',
    period TEXT DEFAULT '', checks_used INTEGER DEFAULT 0, webhook_url TEXT DEFAULT '',
    alert_email TEXT DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS org_users (
    id INTEGER PRIMARY KEY AUTOINCREMENT, org_id TEXT NOT NULL, email TEXT UNIQUE NOT NULL,
    name TEXT DEFAULT '', role TEXT NOT NULL DEFAULT 'viewer', salt TEXT NOT NULL, pw_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS org_api_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT, org_id TEXT NOT NULL, name TEXT DEFAULT '', prefix TEXT NOT NULL,
    key_hash TEXT UNIQUE NOT NULL, created_at TEXT NOT NULL, last_used TEXT DEFAULT '', active INTEGER DEFAULT 1
);
CREATE TABLE IF NOT EXISTS org_watches (
    id INTEGER PRIMARY KEY AUTOINCREMENT, org_id TEXT NOT NULL, kind TEXT NOT NULL, label TEXT DEFAULT '',
    config TEXT DEFAULT '', active INTEGER DEFAULT 1, last_run TEXT DEFAULT '', last_status TEXT DEFAULT '',
    last_message TEXT DEFAULT '', state TEXT DEFAULT '{}', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS org_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT, org_id TEXT NOT NULL, case_id TEXT DEFAULT '', kind TEXT DEFAULT '',
    severity TEXT DEFAULT '', title TEXT NOT NULL, body TEXT DEFAULT '', delivery TEXT DEFAULT '',
    created_at TEXT NOT NULL, read INTEGER DEFAULT 0, archived INTEGER DEFAULT 0,
    archived_at TEXT DEFAULT '', archived_by TEXT DEFAULT '', deleted INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS org_upgrade_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT, org_id TEXT NOT NULL, plan TEXT NOT NULL, note TEXT DEFAULT '',
    created_at TEXT NOT NULL, status TEXT DEFAULT 'new'
);
CREATE TABLE IF NOT EXISTS org_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, org_id TEXT NOT NULL, actor_id INTEGER DEFAULT 0,
    actor_email TEXT DEFAULT '', actor_name TEXT DEFAULT '', actor_role TEXT DEFAULT '',
    action TEXT NOT NULL, target TEXT DEFAULT '', meta TEXT DEFAULT '{}', ip TEXT DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS org_backups (
    id INTEGER PRIMARY KEY AUTOINCREMENT, org_id TEXT NOT NULL, label TEXT DEFAULT '',
    created_by TEXT DEFAULT '', created_at TEXT NOT NULL, size INTEGER DEFAULT 0,
    auto INTEGER DEFAULT 0, data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS org_cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT, org_id TEXT NOT NULL, ref TEXT UNIQUE NOT NULL,
    title TEXT NOT NULL, summary TEXT DEFAULT '', severity TEXT DEFAULT 'medium', status TEXT DEFAULT 'new',
    owner TEXT DEFAULT '', due_at TEXT DEFAULT '', source TEXT DEFAULT '', entities TEXT DEFAULT '{}',
    auto INTEGER DEFAULT 0, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, closed_at TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS org_case_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, org_id TEXT NOT NULL, ref TEXT NOT NULL, kind TEXT DEFAULT 'finding',
    source TEXT DEFAULT '', ext_id TEXT DEFAULT '', summary TEXT NOT NULL, meta TEXT DEFAULT '{}',
    actor_email TEXT DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS org_agents (
    id INTEGER PRIMARY KEY AUTOINCREMENT, org_id TEXT NOT NULL, agent_id TEXT NOT NULL, hostname TEXT DEFAULT '',
    os TEXT DEFAULT '', ip TEXT DEFAULT '', version TEXT DEFAULT '', status TEXT DEFAULT 'pending',
    last_seen TEXT DEFAULT '', created_at TEXT NOT NULL, UNIQUE(org_id, agent_id)
);
CREATE TABLE IF NOT EXISTS org_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT, org_id TEXT NOT NULL, case_ref TEXT DEFAULT '', action TEXT NOT NULL,
    target TEXT DEFAULT '', params TEXT DEFAULT '{}', status TEXT DEFAULT 'queued', requested_by TEXT DEFAULT '',
    created_at TEXT NOT NULL, dispatched_at TEXT DEFAULT '', done_at TEXT DEFAULT '', result TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS org_desk (
    org_id TEXT PRIMARY KEY, dry_run INTEGER DEFAULT 1, on_call_email TEXT DEFAULT '',
    escalation_minutes INTEGER DEFAULT 15, digest_hour INTEGER DEFAULT 8, leak_terms TEXT DEFAULT '',
    github_token TEXT DEFAULT '', updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS org_vulns (
    id INTEGER PRIMARY KEY AUTOINCREMENT, org_id TEXT NOT NULL, ext_id TEXT NOT NULL, host TEXT DEFAULT '',
    cve TEXT DEFAULT '', package TEXT DEFAULT '', version TEXT DEFAULT '', severity TEXT DEFAULT 'medium',
    status TEXT DEFAULT 'open', detected_at TEXT DEFAULT '', updated_at TEXT NOT NULL, UNIQUE(org_id, ext_id)
);
CREATE TABLE IF NOT EXISTS org_leaks (
    id INTEGER PRIMARY KEY AUTOINCREMENT, org_id TEXT NOT NULL, term TEXT NOT NULL, repo TEXT DEFAULT '',
    path TEXT DEFAULT '', url TEXT DEFAULT '', excerpt TEXT DEFAULT '', status TEXT DEFAULT 'new',
    case_ref TEXT DEFAULT '', found_at TEXT NOT NULL, UNIQUE(org_id, term, repo, path)
);
CREATE TABLE IF NOT EXISTS org_digests (
    id INTEGER PRIMARY KEY AUTOINCREMENT, org_id TEXT NOT NULL, day TEXT NOT NULL, summary TEXT DEFAULT '{}',
    delivery TEXT DEFAULT '', created_at TEXT NOT NULL, UNIQUE(org_id, day)
);
CREATE TABLE IF NOT EXISTS org_login_fails (
    id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL, ip TEXT DEFAULT '',
    created_at TEXT NOT NULL
);
"""

PG_SCHEMA = [
    """CREATE TABLE IF NOT EXISTS hold_app.orgs (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT DEFAULT '', plan TEXT DEFAULT 'free',
        period TEXT DEFAULT '', checks_used INTEGER DEFAULT 0, webhook_url TEXT DEFAULT '',
        alert_email TEXT DEFAULT '', created_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS hold_app.org_users (
        id SERIAL PRIMARY KEY, org_id TEXT NOT NULL, email TEXT UNIQUE NOT NULL, name TEXT DEFAULT '',
        role TEXT NOT NULL DEFAULT 'viewer', salt TEXT NOT NULL, pw_hash TEXT NOT NULL, created_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS hold_app.org_api_keys (
        id SERIAL PRIMARY KEY, org_id TEXT NOT NULL, name TEXT DEFAULT '', prefix TEXT NOT NULL,
        key_hash TEXT UNIQUE NOT NULL, created_at TEXT NOT NULL, last_used TEXT DEFAULT '', active INTEGER DEFAULT 1)""",
    """CREATE TABLE IF NOT EXISTS hold_app.org_watches (
        id SERIAL PRIMARY KEY, org_id TEXT NOT NULL, kind TEXT NOT NULL, label TEXT DEFAULT '',
        config TEXT DEFAULT '', active INTEGER DEFAULT 1, last_run TEXT DEFAULT '', last_status TEXT DEFAULT '',
        last_message TEXT DEFAULT '', state TEXT DEFAULT '{}', created_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS hold_app.org_alerts (
        id SERIAL PRIMARY KEY, org_id TEXT NOT NULL, case_id TEXT DEFAULT '', kind TEXT DEFAULT '',
        severity TEXT DEFAULT '', title TEXT NOT NULL, body TEXT DEFAULT '', delivery TEXT DEFAULT '',
        created_at TEXT NOT NULL, read INTEGER DEFAULT 0, archived INTEGER DEFAULT 0,
        archived_at TEXT DEFAULT '', archived_by TEXT DEFAULT '', deleted INTEGER DEFAULT 0)""",
    """CREATE TABLE IF NOT EXISTS hold_app.org_upgrade_requests (
        id SERIAL PRIMARY KEY, org_id TEXT NOT NULL, plan TEXT NOT NULL, note TEXT DEFAULT '',
        created_at TEXT NOT NULL, status TEXT DEFAULT 'new')""",
    """CREATE TABLE IF NOT EXISTS hold_app.org_events (
        id SERIAL PRIMARY KEY, org_id TEXT NOT NULL, actor_id INTEGER DEFAULT 0,
        actor_email TEXT DEFAULT '', actor_name TEXT DEFAULT '', actor_role TEXT DEFAULT '',
        action TEXT NOT NULL, target TEXT DEFAULT '', meta TEXT DEFAULT '{}', ip TEXT DEFAULT '',
        created_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS hold_app.org_backups (
        id SERIAL PRIMARY KEY, org_id TEXT NOT NULL, label TEXT DEFAULT '',
        created_by TEXT DEFAULT '', created_at TEXT NOT NULL, size INTEGER DEFAULT 0,
        auto INTEGER DEFAULT 0, data TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS hold_app.org_cases (
        id SERIAL PRIMARY KEY, org_id TEXT NOT NULL, ref TEXT UNIQUE NOT NULL,
        title TEXT NOT NULL, summary TEXT DEFAULT '', severity TEXT DEFAULT 'medium', status TEXT DEFAULT 'new',
        owner TEXT DEFAULT '', due_at TEXT DEFAULT '', source TEXT DEFAULT '', entities TEXT DEFAULT '{}',
        auto INTEGER DEFAULT 0, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, closed_at TEXT DEFAULT '')""",
    """CREATE TABLE IF NOT EXISTS hold_app.org_case_events (
        id SERIAL PRIMARY KEY, org_id TEXT NOT NULL, ref TEXT NOT NULL, kind TEXT DEFAULT 'finding',
        source TEXT DEFAULT '', ext_id TEXT DEFAULT '', summary TEXT NOT NULL, meta TEXT DEFAULT '{}',
        actor_email TEXT DEFAULT '', created_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS hold_app.org_agents (
        id SERIAL PRIMARY KEY, org_id TEXT NOT NULL, agent_id TEXT NOT NULL, hostname TEXT DEFAULT '',
        os TEXT DEFAULT '', ip TEXT DEFAULT '', version TEXT DEFAULT '', status TEXT DEFAULT 'pending',
        last_seen TEXT DEFAULT '', created_at TEXT NOT NULL, UNIQUE(org_id, agent_id))""",
    """CREATE TABLE IF NOT EXISTS hold_app.org_actions (
        id SERIAL PRIMARY KEY, org_id TEXT NOT NULL, case_ref TEXT DEFAULT '', action TEXT NOT NULL,
        target TEXT DEFAULT '', params TEXT DEFAULT '{}', status TEXT DEFAULT 'queued', requested_by TEXT DEFAULT '',
        created_at TEXT NOT NULL, dispatched_at TEXT DEFAULT '', done_at TEXT DEFAULT '', result TEXT DEFAULT '')""",
    """CREATE TABLE IF NOT EXISTS hold_app.org_desk (
        org_id TEXT PRIMARY KEY, dry_run INTEGER DEFAULT 1, on_call_email TEXT DEFAULT '',
        escalation_minutes INTEGER DEFAULT 15, digest_hour INTEGER DEFAULT 8, leak_terms TEXT DEFAULT '',
        github_token TEXT DEFAULT '', updated_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS hold_app.org_vulns (
        id SERIAL PRIMARY KEY, org_id TEXT NOT NULL, ext_id TEXT NOT NULL, host TEXT DEFAULT '',
        cve TEXT DEFAULT '', package TEXT DEFAULT '', version TEXT DEFAULT '', severity TEXT DEFAULT 'medium',
        status TEXT DEFAULT 'open', detected_at TEXT DEFAULT '', updated_at TEXT NOT NULL, UNIQUE(org_id, ext_id))""",
    """CREATE TABLE IF NOT EXISTS hold_app.org_leaks (
        id SERIAL PRIMARY KEY, org_id TEXT NOT NULL, term TEXT NOT NULL, repo TEXT DEFAULT '',
        path TEXT DEFAULT '', url TEXT DEFAULT '', excerpt TEXT DEFAULT '', status TEXT DEFAULT 'new',
        case_ref TEXT DEFAULT '', found_at TEXT NOT NULL, UNIQUE(org_id, term, repo, path))""",
    """CREATE TABLE IF NOT EXISTS hold_app.org_digests (
        id SERIAL PRIMARY KEY, org_id TEXT NOT NULL, day TEXT NOT NULL, summary TEXT DEFAULT '{}',
        delivery TEXT DEFAULT '', created_at TEXT NOT NULL, UNIQUE(org_id, day))""",
    """CREATE TABLE IF NOT EXISTS hold_app.org_login_fails (
        id SERIAL PRIMARY KEY, email TEXT NOT NULL, ip TEXT DEFAULT '', created_at TEXT NOT NULL)""",
]


class TeamError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _period() -> str:
    return time.strftime("%Y-%m-%d", time.gmtime())


def _hash_pw(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)


_TEAM_TABLE_RE = re.compile(
    r"\b(FROM|INTO|UPDATE|JOIN)\s+(orgs|org_users|org_api_keys|org_watches|org_alerts|org_upgrade_requests|org_backups|suppliers|org_cases|org_case_events|org_agents|org_actions|org_desk|org_vulns|org_leaks|org_digests|org_login_fails)\b",
    re.I,
)


def _app_sql(sql: str) -> str:
    return _TEAM_TABLE_RE.sub(lambda m: f"{m.group(1)} hold_app.{m.group(2)}", sql)


SEVERITIES = ("critical", "high", "medium", "low")
SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
CASE_STATUSES = ("new", "triaged", "contained", "closed")
CASE_SOURCES = ("mail", "phone", "server", "signin", "network", "agent", "leak", "manual")
ENTITY_KEYS = ("users", "hosts", "ips", "senders", "domains", "phones")
DUE_HOURS = {"critical": 4, "high": 24, "medium": 72, "low": 168}
EDGE_ACTIONS = ("block_ip", "kill_process", "disable_user", "isolate_host")
CLOUD_ACTIONS = ("quarantine_mail", "block_sender", "disable_account", "revoke_sessions")
ALL_ACTIONS = EDGE_ACTIONS + CLOUD_ACTIONS
APPROVAL_ACTIONS = ("block_sender", "disable_account", "revoke_sessions", "isolate_host")
ACTION_NAMES = {
    "block_ip": "Block IP address", "kill_process": "Stop process", "disable_user": "Disable local user",
    "isolate_host": "Isolate server", "quarantine_mail": "Move message to spam", "block_sender": "Block sender",
    "disable_account": "Disable mail account", "revoke_sessions": "Sign user out of all sessions",
}
ACTION_PHRASES = {
    "block_ip": "block IP address", "kill_process": "stop process", "disable_user": "disable local user",
    "isolate_host": "isolate server", "quarantine_mail": "move message to spam", "block_sender": "block sender",
    "disable_account": "disable mail account", "revoke_sessions": "sign user out of all sessions",
}
ACTION_STATUS = {
    "queued": "Queued", "pending_approval": "Waiting for approval", "dispatched": "Sent to server",
    "done": "Done", "failed": "Failed", "rejected": "Rejected",
}
ACTION_EFFECT = {
    "quarantine_mail": "Move one message out of the inbox to Spam or Junk. The message stays in the mailbox and can be moved back.",
    "block_sender": "Block a sender for the whole company. Microsoft 365 needs an Exchange admin for this. Google Workspace uses a Gmail filter.",
    "disable_account": "Stop a mail account from signing in. Reversible only by an admin.",
    "revoke_sessions": "Sign the user out of all active sessions.",
    "block_ip": "Block an IP address on the server firewall. Remove the rule on the server to undo it.",
    "kill_process": "Stop one process on a server. The service starts again on the next restart if it is enabled.",
    "disable_user": "Disable one local user on a server. An admin can enable the user again.",
    "isolate_host": "Cut a server off the network with local firewall rules. An admin must remove the rules on the server to restore access.",
}


def normalize_entities(raw) -> dict:
    """Clean one case's linked items. Lists or comma text in, lowercase lists out."""
    out: dict = {k: [] for k in ENTITY_KEYS}
    if not isinstance(raw, dict):
        return out
    for key in ENTITY_KEYS:
        val = raw.get(key)
        if isinstance(val, str):
            val = re.split(r"[,\n]", val)
        if not isinstance(val, (list, tuple)):
            continue
        seen = []
        for item in val:
            s = str(item or "").strip().lower()[:200]
            if s and s not in seen:
                seen.append(s)
            if len(seen) >= 50:
                break
        out[key] = seen
    return out


def merge_entities(a, b) -> dict:
    left, right = normalize_entities(a), normalize_entities(b)
    return {k: list(dict.fromkeys(left[k] + right[k])) for k in ENTITY_KEYS}


def shared_entities(a, b) -> list[str]:
    left, right = normalize_entities(a), normalize_entities(b)
    hits = []
    for key in ENTITY_KEYS:
        for item in left[key]:
            if item in right[key]:
                hits.append("%s:%s" % (key, item))
    return hits


def map_wazuh_level(level) -> str:
    try:
        n = int(level)
    except (TypeError, ValueError):
        n = 0
    if n >= 12:
        return "critical"
    if n >= 8:
        return "high"
    if n >= 5:
        return "medium"
    return "low"


class Team:
    def __init__(self, data_dir: str | Path, key: bytes):
        self.data_dir = Path(data_dir)
        self.db_path = self.data_dir / "hold.db"
        self.key = key
        self.pg_url = (os.environ.get("HOLD_DB_URL", "") or os.environ.get("HOLD_VAULT_DB_URL", "")).strip()
        self._ensure_store()
        self._init_schema()

    def _ensure_store(self) -> None:
        from . import store

        if self.pg_url:
            store._pg().close()
        else:
            store.connect(self.db_path).close()

    def _connect(self):
        if self.pg_url:
            from . import store

            return store._pg(), True
        con = sqlite3.connect(str(self.db_path), timeout=10)
        con.row_factory = sqlite3.Row
        return con, False

    def _exec(self, sql: str, params=()):
        con, pg = self._connect()
        if pg:
            from psycopg2.extras import RealDictCursor

            cur = con.cursor(cursor_factory=RealDictCursor)
        else:
            cur = con.cursor()
        cur.execute(_app_sql(sql.replace("?", "%s")) if pg else sql, params)
        return con, cur

    def _one(self, sql: str, params=()):
        con, cur = self._exec(sql, params)
        try:
            row = cur.fetchone()
            return dict(row) if row else None
        finally:
            con.close()

    def _all(self, sql: str, params=()):
        con, cur = self._exec(sql, params)
        try:
            rows = cur.fetchall()
            return [dict(r) for r in rows]
        finally:
            con.close()

    def _write(self, sql: str, params=()) -> int:
        con, cur = self._exec(sql, params)
        try:
            con.commit()
            return cur.rowcount
        finally:
            con.close()

    def _insert(self, sql: str, params=()) -> int:
        con, cur = self._exec(sql + " RETURNING id", params)
        try:
            row = cur.fetchone()
            con.commit()
            val = row["id"] if isinstance(row, dict) else row[0]
            return int(val)
        finally:
            con.close()

    def _init_schema(self) -> None:
        if self.pg_url:
            con, pg = self._connect()
            cur = con.cursor()
            for stmt in PG_SCHEMA:
                cur.execute(stmt)
            for col, ddl in (("archived", "INTEGER DEFAULT 0"), ("archived_at", "TEXT DEFAULT ''"),
                             ("archived_by", "TEXT DEFAULT ''"), ("deleted", "INTEGER DEFAULT 0")):
                cur.execute("ALTER TABLE hold_app.org_alerts ADD COLUMN IF NOT EXISTS %s %s" % (col, ddl))
            for col, ddl in (("totp_secret", "TEXT DEFAULT ''"), ("totp_enabled", "INTEGER DEFAULT 0"),
                             ("recovery_hashes", "TEXT DEFAULT ''")):
                cur.execute("ALTER TABLE hold_app.org_users ADD COLUMN IF NOT EXISTS %s %s" % (col, ddl))
            con.commit()
            con.close()
        else:
            con = sqlite3.connect(str(self.db_path), timeout=10)
            con.executescript(SQLITE_SCHEMA)
            have = {r[1] for r in con.execute("PRAGMA table_info(org_alerts)").fetchall()}
            for col, ddl in (("archived", "INTEGER DEFAULT 0"), ("archived_at", "TEXT DEFAULT ''"),
                             ("archived_by", "TEXT DEFAULT ''"), ("deleted", "INTEGER DEFAULT 0")):
                if col not in have:
                    con.execute("ALTER TABLE org_alerts ADD COLUMN %s %s" % (col, ddl))
            users = {r[1] for r in con.execute("PRAGMA table_info(org_users)").fetchall()}
            for col, ddl in (("totp_secret", "TEXT DEFAULT ''"), ("totp_enabled", "INTEGER DEFAULT 0"),
                             ("recovery_hashes", "TEXT DEFAULT ''")):
                if col not in users:
                    con.execute("ALTER TABLE org_users ADD COLUMN %s %s" % (col, ddl))
            con.commit()
            con.close()

    # ------------------------------------------------------------------ orgs
    def create_org(self, org_name: str, name: str, email: str, password: str) -> tuple[dict, dict]:
        org_name = (org_name or "").strip()[:120]
        name = (name or "").strip()[:120]
        email = (email or "").strip().lower()
        if not org_name:
            raise TeamError("Type the organisation name.")
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
            raise TeamError("Type a valid email address.")
        if len(password or "") < 8:
            raise TeamError("Use a password with at least 8 characters.")
        if self._one("SELECT id FROM org_users WHERE email=?", (email,)):
            raise TeamError("An account with this email already exists. Sign in instead.", 409)
        org_id = "ORG-" + secrets.token_hex(4).upper()
        now = _now()
        self._write(
            "INSERT INTO orgs (id, name, email, plan, period, checks_used, webhook_url, alert_email, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (org_id, org_name, email, "free", _period(), 0, "", email, now),
        )
        salt = secrets.token_bytes(16)
        pw_hash = _hash_pw(password, salt)
        uid = self._insert(
            "INSERT INTO org_users (org_id, email, name, role, salt, pw_hash, created_at) VALUES (?,?,?,?,?,?,?)",
            (org_id, email, name or email.split("@")[0], "owner", base64.b64encode(salt).decode(), base64.b64encode(pw_hash).decode(), now),
        )
        user = {"id": uid, "org_id": org_id, "email": email, "name": name or email.split("@")[0], "role": "owner"}
        return self.get_org(org_id), user

    def get_org(self, org_id: str) -> dict | None:
        org = self._one("SELECT * FROM orgs WHERE id=?", (org_id,))
        if not org:
            return None
        if org.get("period") != _period():
            self._write("UPDATE orgs SET period=?, checks_used=0 WHERE id=?", (_period(), org_id))
            org = self._one("SELECT * FROM orgs WHERE id=?", (org_id,))
        return org

    def plan_for(self, org: dict) -> dict:
        return PLANS.get((org or {}).get("plan"), PLANS["free"])

    def usage(self, org_id: str) -> dict:
        row = self._one(
            "SELECT orgs.*, "
            "(SELECT COUNT(*) FROM suppliers WHERE suppliers.org_id=orgs.id) AS n_suppliers, "
            "(SELECT COUNT(*) FROM org_users WHERE org_users.org_id=orgs.id) AS n_members, "
            "(SELECT COUNT(*) FROM org_watches WHERE org_watches.org_id=orgs.id AND org_watches.active=1) AS n_watches, "
            "(SELECT COUNT(*) FROM org_api_keys WHERE org_api_keys.org_id=orgs.id AND org_api_keys.active=1) AS n_keys, "
            "(SELECT COUNT(*) FROM org_alerts WHERE org_alerts.org_id=orgs.id AND org_alerts.read=0 AND org_alerts.archived=0 AND org_alerts.deleted=0) AS n_unread "
            "FROM orgs WHERE orgs.id=?", (org_id,))
        if not row:
            raise TeamError("Workspace not found.", 404)
        if row.get("period") != _period():
            self._write("UPDATE orgs SET period=?, checks_used=0 WHERE id=?", (_period(), org_id))
            row["period"] = _period()
            row["checks_used"] = 0
        org = {k: v for k, v in row.items() if not k.startswith("n_")}
        unread = int(row.get("n_unread") or 0)
        plan = self.plan_for(org)
        used = int(org.get("checks_used") or 0)
        limit = int(plan["checks"])
        if (org.get("plan") or "free") == "free":
            limit = licence.daily_limit(self.data_dir)
        return {
            "org": org, "plan": plan,
            "checks_used": used, "checks_limit": limit, "checks_left": max(limit - used, 0),
            "suppliers": int(row.get("n_suppliers") or 0), "suppliers_limit": int(plan["suppliers"]),
            "members": int(row.get("n_members") or 0), "members_limit": int(plan["members"]),
            "watches": int(row.get("n_watches") or 0), "watches_limit": int(plan["watches"]),
            "api_keys": int(row.get("n_keys") or 0), "api_keys_limit": int(plan["api_keys"]),
            "unread_alerts": unread,
        }

    def consume_check(self, org_id: str) -> dict:
        org = self.get_org(org_id)
        if not org:
            raise TeamError("Workspace not found.", 404)
        plan = self.plan_for(org)
        used = int(org.get("checks_used") or 0)
        limit = int(plan["checks"])
        if (org.get("plan") or "free") == "free":
            limit = licence.daily_limit(self.data_dir)
        if used >= limit:
            raise TeamError("Daily free test limit of %d checks reached. Wait until tomorrow, or use the Email me link for a higher limit." % limit, 402)
        self._write("UPDATE orgs SET checks_used=checks_used+1 WHERE id=?", (org_id,))
        return self.get_org(org_id)

    def update_settings(self, actor: dict, webhook_url: str, alert_email: str) -> None:
        self._require_manage(actor)
        webhook_url = (webhook_url or "").strip()[:500]
        alert_email = (alert_email or "").strip().lower()[:200]
        if webhook_url:
            self._check_webhook_url(webhook_url)
        if alert_email and not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", alert_email):
            raise TeamError("Type a valid alert email or leave it empty.")
        self._write("UPDATE orgs SET webhook_url=?, alert_email=? WHERE id=?", (webhook_url, alert_email, actor["org_id"]))

    def send_test_alert(self, actor: dict) -> dict:
        self._require_manage(actor)
        org = self.get_org(actor["org_id"])
        if not org:
            raise TeamError("Workspace not found.", 404)
        if not (org.get("webhook_url") or org.get("alert_email")):
            raise TeamError("Add an alert email, a webhook URL, or both first.")
        alert = self.add_alert(actor["org_id"], "", "test", "CHECK", "Test alert from Hold",
                               "This is a test alert from %s. HOLD and CHECK alerts follow the same path." % org.get("name", "your workspace"), deliver=True)
        return {"alert": alert, "delivery": alert.get("delivery", "")}

    def _check_webhook_url(self, url: str) -> None:
        p = urllib.parse.urlparse(url)
        if p.scheme not in ("https", "http") or not p.hostname:
            raise TeamError("Type a full webhook URL that starts with https://.")
        host = p.hostname.lower()
        if host in ("localhost",) or host.endswith(".local") or host.endswith(".internal"):
            raise TeamError("Use a public webhook URL.")
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                raise TeamError("Use a public webhook URL.")
        except ValueError:
            pass

    # --------------------------------------------------------------- members
    def auth(self, email: str, password: str) -> dict | None:
        email = (email or "").strip().lower()
        u = self._one("SELECT * FROM org_users WHERE email=?", (email,))
        if not u:
            return None
        salt = base64.b64decode(u["salt"])
        expected = base64.b64decode(u["pw_hash"])
        got = _hash_pw(password or "", salt)
        if not hmac.compare_digest(got, expected):
            return None
        org = self.get_org(u["org_id"])
        if not org:
            return None
        return {"id": int(u["id"]), "org_id": u["org_id"], "email": u["email"], "name": u["name"], "role": u["role"],
                "mfa": bool(int(u.get("totp_enabled") or 0))}

    def login_blocked(self, email: str) -> bool:
        email = (email or "").strip().lower()[:200]
        if not email:
            return False
        cutoff = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 600))
        row = self._one("SELECT COUNT(*) AS n FROM org_login_fails WHERE email=? AND created_at>=?", (email, cutoff))
        return int((row or {}).get("n") or 0) >= 5

    def note_login_fail(self, email: str, ip: str) -> None:
        email = (email or "").strip().lower()[:200]
        if not email:
            return
        old = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 86400))
        self._write("DELETE FROM org_login_fails WHERE created_at<?", (old,))
        self._insert("INSERT INTO org_login_fails (email, ip, created_at) VALUES (?,?,?)",
                     (email, (ip or "")[:80], _now()))

    def clear_login_fails(self, email: str) -> None:
        email = (email or "").strip().lower()[:200]
        if email:
            self._write("DELETE FROM org_login_fails WHERE email=?", (email,))

    def user_by_id(self, uid: int) -> dict | None:
        return self._one("SELECT id, org_id, email, name, role FROM org_users WHERE id=?", (int(uid),))

    def members(self, org_id: str) -> list[dict]:
        return self._all("SELECT id, org_id, email, name, role, created_at FROM org_users WHERE org_id=? ORDER BY id", (org_id,))

    def add_member(self, actor: dict, email: str, name: str, role: str, password: str) -> dict:
        self._require_manage(actor)
        if role not in ("admin", "analyst", "viewer"):
            raise TeamError("Choose admin, analyst or viewer.")
        if actor.get("role") == "admin" and role == "admin":
            raise TeamError("Only the owner can add another admin.", 403)
        email = (email or "").strip().lower()
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
            raise TeamError("Type a valid email address.")
        if len(password or "") < 8:
            raise TeamError("Use a password with at least 8 characters.")
        if self._one("SELECT id FROM org_users WHERE email=?", (email,)):
            raise TeamError("That email is already in use.", 409)
        usage = self.usage(actor["org_id"])
        if usage["members"] >= usage["members_limit"]:
            raise TeamError("Your plan allows %d members. Upgrade to add more." % usage["members_limit"], 402)
        salt = secrets.token_bytes(16)
        pw_hash = _hash_pw(password, salt)
        uid = self._insert(
            "INSERT INTO org_users (org_id, email, name, role, salt, pw_hash, created_at) VALUES (?,?,?,?,?,?,?)",
            (actor["org_id"], email, (name or email.split("@")[0]).strip()[:120], role,
             base64.b64encode(salt).decode(), base64.b64encode(pw_hash).decode(), _now()),
        )
        return {"id": uid, "org_id": actor["org_id"], "email": email, "name": name or email.split("@")[0], "role": role}

    def remove_member(self, actor: dict, user_id: int) -> None:
        self._require_manage(actor)
        u = self._one("SELECT id, org_id, role FROM org_users WHERE id=?", (int(user_id),))
        if not u or u["org_id"] != actor["org_id"]:
            raise TeamError("Member not found.", 404)
        if u["role"] == "owner":
            raise TeamError("The owner cannot be removed.")
        if int(u["id"]) == int(actor["id"]):
            raise TeamError("You cannot remove your own account.")
        self._write("DELETE FROM org_users WHERE id=? AND org_id=?", (int(user_id), actor["org_id"]))

    def _require_manage(self, actor: dict) -> None:
        if not actor or actor.get("role") not in MANAGE_ROLES:
            raise TeamError("Only an owner or admin can do this.", 403)

    def require_manage(self, actor: dict) -> None:
        self._require_manage(actor)

    def require_write(self, actor: dict) -> None:
        if not actor or actor.get("role") not in WRITE_ROLES:
            raise TeamError("Your role can view cases but cannot change this workspace.", 403)

    # --------------------------------------------------------------- sessions
    def session_token(self, user: dict) -> str:
        exp = int(time.time()) + 7 * 86400
        msg = "%d.%d" % (int(user["id"]), exp)
        sig = hmac.new(self.key, ("team:" + msg).encode(), hashlib.sha256).hexdigest()
        return msg + "." + sig

    def user_from_session(self, raw: str) -> dict | None:
        if not raw:
            return None
        parts = raw.rsplit(".", 1)
        if len(parts) != 2:
            return None
        msg, sig = parts
        good = hmac.new(self.key, ("team:" + msg).encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, good):
            return None
        try:
            uid, exp = msg.split(".")
            if int(exp) < time.time():
                return None
            return self.user_by_id(int(uid))
        except Exception:
            return None

    def pending_token(self, user: dict, step: str) -> str:
        exp = int(time.time()) + 600
        msg = "%s.%d.%d" % (step, int(user["id"]), exp)
        sig = hmac.new(self.key, ("mfa:" + msg).encode(), hashlib.sha256).hexdigest()
        return msg + "." + sig

    def user_from_pending(self, raw: str, step: str) -> dict | None:
        if not raw or "." not in raw:
            return None
        msg, sig = raw.rsplit(".", 1)
        good = hmac.new(self.key, ("mfa:" + msg).encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, good):
            return None
        parts = msg.split(".")
        if len(parts) != 3 or parts[0] != step:
            return None
        try:
            if int(parts[2]) < time.time():
                return None
            return self.user_by_id(int(parts[1]))
        except Exception:
            return None

    def _seal_mfa(self, plain: bytes) -> str:
        nonce = secrets.token_bytes(12)
        blob = nonce + AESGCM(self.key).encrypt(nonce, plain, b"hold-mfa")
        return base64.b64encode(blob).decode()

    def _open_mfa(self, text: str) -> bytes:
        raw = base64.b64decode(text)
        return AESGCM(self.key).decrypt(raw[:12], raw[12:], b"hold-mfa")

    def mfa_on(self, user_id: int) -> bool:
        row = self._one("SELECT totp_enabled FROM org_users WHERE id=?", (int(user_id),))
        return bool(row and int(row.get("totp_enabled") or 0))

    def mfa_setup(self, user: dict) -> dict:
        from . import mfa

        row = self._one("SELECT email, totp_secret, totp_enabled FROM org_users WHERE id=?", (int(user["id"]),))
        if not row:
            raise TeamError("Sign in again.", 401)
        if int(row.get("totp_enabled") or 0):
            raise TeamError("This account already has a code.", 409)
        if row.get("totp_secret"):
            raw = self._open_mfa(row["totp_secret"])
        else:
            raw = secrets.token_bytes(20)
            self._write("UPDATE org_users SET totp_secret=? WHERE id=?", (self._seal_mfa(raw), int(user["id"])))
        secret = base64.b32encode(raw).decode().rstrip("=")
        return {"secret": secret, "secret_grouped": mfa.grouped(secret), "email": row["email"],
                "otpauth": mfa.otpauth(row["email"], secret)}

    def mfa_enable(self, user: dict, code: str) -> list[str]:
        from . import mfa

        row = self._one("SELECT totp_secret, totp_enabled FROM org_users WHERE id=?", (int(user["id"]),))
        if not row or not row.get("totp_secret"):
            raise TeamError("Open the setup page again.", 400)
        if int(row.get("totp_enabled") or 0):
            raise TeamError("This account already has a code.", 409)
        if not mfa.totp_ok(self._open_mfa(row["totp_secret"]), code):
            raise TeamError("That code is not right. Check the time on your phone and try the new code.", 401)
        codes = [secrets.token_hex(4) for _ in range(8)]
        hashes = json.dumps([mfa.recovery_hash(item) for item in codes])
        self._write("UPDATE org_users SET totp_enabled=1, recovery_hashes=? WHERE id=?", (hashes, int(user["id"])))
        return codes

    def mfa_verify(self, user: dict, code: str) -> None:
        from . import mfa

        row = self._one("SELECT totp_secret, totp_enabled, recovery_hashes FROM org_users WHERE id=?", (int(user["id"]),))
        if not row or not int(row.get("totp_enabled") or 0) or not row.get("totp_secret"):
            raise TeamError("Set up the authenticator first.", 400)
        text = mfa.clean_code(code)
        if mfa.totp_ok(self._open_mfa(row["totp_secret"]), text):
            return
        try:
            hashes = json.loads(row.get("recovery_hashes") or "[]")
        except json.JSONDecodeError:
            hashes = []
        want = mfa.recovery_hash(text)
        if want in hashes:
            hashes = [item for item in hashes if item != want]
            self._write("UPDATE org_users SET recovery_hashes=? WHERE id=?", (json.dumps(hashes), int(user["id"])))
            return
        raise TeamError("That code is not right.", 401)

    # --------------------------------------------------------------- API keys
    def _key_hash(self, key: str) -> str:
        return hashlib.sha256(("hold-api:" + key).encode()).hexdigest()

    def create_api_key(self, actor: dict, name: str) -> dict:
        self._require_manage(actor)
        usage = self.usage(actor["org_id"])
        if usage["api_keys"] >= usage["api_keys_limit"]:
            raise TeamError("Your plan allows %d API keys. Upgrade to add more." % usage["api_keys_limit"], 402)
        prefix = secrets.token_hex(4)
        secret = secrets.token_urlsafe(24)
        full = "hld_%s_%s" % (prefix, secret)
        key_hash = self._key_hash(full)
        now = _now()
        kid = self._insert(
            "INSERT INTO org_api_keys (org_id, name, prefix, key_hash, created_at, last_used, active) VALUES (?,?,?,?,?,?,?)",
            (actor["org_id"], (name or "API key").strip()[:80], prefix, key_hash, now, "", 1),
        )
        return {"id": kid, "name": name or "API key", "prefix": prefix, "key": full, "created_at": now}

    def list_api_keys(self, org_id: str) -> list[dict]:
        return self._all("SELECT id, org_id, name, prefix, created_at, last_used, active FROM org_api_keys WHERE org_id=? AND active=1 ORDER BY id DESC", (org_id,))

    def revoke_api_key(self, actor: dict, key_id: int) -> None:
        self._require_manage(actor)
        self._write("UPDATE org_api_keys SET active=0 WHERE id=? AND org_id=?", (int(key_id), actor["org_id"]))

    def api_key_org(self, key: str) -> tuple[dict | None, dict | None]:
        key = (key or "").strip()
        if not key:
            return None, None
        row = self._one("SELECT * FROM org_api_keys WHERE key_hash=? AND active=1", (self._key_hash(key),))
        if not row:
            return None, None
        org = self.get_org(row["org_id"])
        if not org:
            return None, None
        self._write("UPDATE org_api_keys SET last_used=? WHERE id=?", (_now(), int(row["id"])))
        return org, row

    # ----------------------------------------------------------------- watches
    def _encrypt_config(self, cfg: dict) -> str:
        nonce = secrets.token_bytes(12)
        blob = AESGCM(self.key).encrypt(nonce, json.dumps(cfg, sort_keys=True).encode("utf-8"), b"hold-watch")
        return base64.b64encode(nonce + blob).decode("ascii")

    def _decrypt_config(self, text: str) -> dict:
        raw = base64.b64decode(text or "")
        if len(raw) < 13:
            return {}
        plain = AESGCM(self.key).decrypt(raw[:12], raw[12:], b"hold-watch")
        return json.loads(plain.decode("utf-8"))

    def add_domain_watch(self, actor: dict, label: str, domain: str) -> dict:
        self.require_write(actor)
        domain = (domain or "").strip().lower().rstrip(".")
        if not re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", domain):
            raise TeamError("Type a valid domain, such as clinic.com.")
        return self._add_watch(actor, "domain", label or domain, {"domain": domain})

    def add_mailbox_watch(self, actor: dict, label: str, host: str, port: int, username: str, password: str,
                          scope: str = "unread") -> dict:
        self.require_write(actor)
        host = (host or "").strip().lower()
        username = (username or "").strip()
        password = (password or "").strip()
        scope = (scope or "unread").strip().lower()
        if scope not in ("unread", "all"):
            raise TeamError("Choose new unread mail or all mail.")
        if not host or not username or not password:
            raise TeamError("Type the mail server, username and app password.")
        if int(port or 993) not in (143, 993):
            raise TeamError("Use port 993 for secure IMAP, or 143.")
        if host.endswith("gmail.com") or host.endswith("googlemail.com"):
            password = password.replace(" ", "")
            if len(password) != 16 or not re.match(r"^[A-Za-z0-9]+$", password):
                raise TeamError("Gmail app passwords are 16 letters and numbers. Create one at myaccount.google.com/apppasswords and paste that 16-letter code. Your normal Gmail password will not work.")
        if not username or ("@" not in username and host.endswith("gmail.com")):
            raise TeamError("Gmail needs your full Gmail address as the username, such as you@gmail.com.")
        return self._add_watch(actor, "mailbox", label or username, {
            "host": host, "port": int(port or 993), "username": username, "password": password, "scope": scope,
        })

    def add_microsoft_watch(self, actor: dict, label: str, tenant_id: str, client_id: str, client_secret: str,
                            mailbox: str, scope: str = "unread") -> dict:
        self.require_write(actor)
        scope = (scope or "unread").strip().lower()
        if scope not in ("unread", "all"):
            raise TeamError("Choose new unread mail or all mail.")
        tenant_id = (tenant_id or "").strip()
        client_id = (client_id or "").strip()
        client_secret = (client_secret or "").strip()
        mailbox = (mailbox or "").strip()
        missing = []
        if not tenant_id:
            missing.append("Directory (tenant) ID")
        if not client_id:
            missing.append("Application (client) ID")
        if not client_secret:
            missing.append("client secret")
        if missing:
            raise TeamError("Microsoft 365 needs the %s." % ", ".join(missing))
        if "@" not in mailbox:
            raise TeamError("Type the mailbox address, such as finance@company.com.")
        return self._add_watch(actor, "microsoft", label or mailbox, {
            "tenant_id": tenant_id, "client_id": client_id, "client_secret": client_secret,
            "mailbox": mailbox, "scope": scope,
        })

    def add_workspace_watch(self, actor: dict, label: str, service_account, admin_email: str,
                            mailbox: str, scope: str = "unread") -> dict:
        self.require_write(actor)
        scope = (scope or "unread").strip().lower()
        if scope not in ("unread", "all"):
            raise TeamError("Choose new unread mail or all mail.")
        acct = service_account
        if isinstance(acct, str):
            try:
                acct = json.loads(acct)
            except Exception:
                raise TeamError("Paste the full service account JSON key file, starting with { and ending with }.")
        if not isinstance(acct, dict) or not str(acct.get("client_email") or "").strip() or not str(acct.get("private_key") or "").strip():
            raise TeamError("The service account JSON key needs client_email and private_key.")
        private_key = str(acct.get("private_key") or "").strip()
        if "BEGIN PRIVATE KEY" not in private_key:
            raise TeamError("The service account JSON key has no private key. Download a new JSON key from Google Cloud.")
        admin_email = (admin_email or "").strip()
        mailbox = (mailbox or "").strip()
        if "@" not in admin_email:
            raise TeamError("Type the Google Workspace admin mailbox, such as admin@company.com.")
        if "@" not in mailbox:
            raise TeamError("Type the mailbox address, such as finance@company.com.")
        return self._add_watch(actor, "workspace", label or mailbox, {
            "client_email": str(acct.get("client_email")).strip(), "private_key": private_key,
            "admin_email": admin_email, "mailbox": mailbox, "scope": scope,
        })

    def add_signin_watch(self, actor: dict, provider: str, cfg: dict, label: str = "") -> dict:
        """Watch Entra ID or Google Workspace sign-in logs with the same app credentials as mail."""
        self.require_write(actor)
        provider = (provider or "").strip().lower()
        cfg = dict(cfg or {})
        if provider == "microsoft":
            for k in ("tenant_id", "client_id", "client_secret"):
                if not str(cfg.get(k) or "").strip():
                    raise TeamError("Microsoft sign-in watch needs the tenant ID, client ID and client secret.")
            cfg.setdefault("mailbox", "signin@noreply.local")
            return self._add_watch(actor, "entra_signin", label or "Microsoft sign-in", cfg)
        if provider == "workspace":
            if not str(cfg.get("client_email") or "").strip() or "BEGIN PRIVATE KEY" not in str(cfg.get("private_key") or ""):
                raise TeamError("Google sign-in watch needs the service account key.")
            if "@" not in str(cfg.get("admin_email") or ""):
                raise TeamError("Google sign-in watch needs the Workspace admin email.")
            cfg.setdefault("mailbox", cfg.get("admin_email"))
            return self._add_watch(actor, "workspace_audit", label or "Google sign-in", cfg)
        raise TeamError("Choose Microsoft 365 or Google Workspace for the sign-in watch.")

    def add_lookalike_watch(self, actor: dict, domain: str, label: str = "") -> dict:
        self.require_write(actor)
        domain = (domain or "").strip().lower()
        if not re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", domain):
            raise TeamError("Type a valid domain, such as clinic.com.")
        return self._add_watch(actor, "lookalike", label or domain, {"domain": domain})

    def _add_watch(self, actor: dict, kind: str, label: str, cfg: dict) -> dict:
        usage = self.usage(actor["org_id"])
        if usage["watches"] >= usage["watches_limit"]:
            raise TeamError("Your plan allows %d watch. Upgrade to add more." % usage["watches_limit"], 402)
        now = _now()
        wid = self._insert(
            "INSERT INTO org_watches (org_id, kind, label, config, active, last_run, last_status, last_message, state, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (actor["org_id"], kind, (label or kind).strip()[:100], self._encrypt_config(cfg), 1, "", "", "", "{}", now),
        )
        return {"id": wid, "kind": kind, "label": label or kind}

    def watchers(self, org_id: str) -> list[dict]:
        rows = self._all("SELECT * FROM org_watches WHERE org_id=? AND active=1 ORDER BY id DESC", (org_id,))
        out = []
        for r in rows:
            try:
                cfg = self._decrypt_config(r.get("config", ""))
            except Exception:
                cfg = {}
            safe = {k: v for k, v in cfg.items()
                    if not any(x in k.lower() for x in ("password", "secret", "private_key"))}
            last_message = r.get("last_message", "")
            if r.get("kind") == "mailbox" and any(x in (last_message or "").lower() for x in ("authenticationfailed", "invalid credentials", "authentication failed")):
                host = safe.get("host", "")
                if "gmail" in (host or "").lower():
                    last_message = ("Gmail rejected the username or app password. Use a 16-letter Google app password, "
                                    "not your normal Gmail password. Remove this watch and add it again with a new app password.")
                else:
                    last_message = "The mail server rejected the username or app password. Check them and add the watch again."
            out.append({
                "id": int(r["id"]), "org_id": r["org_id"], "kind": r["kind"], "label": r.get("label", ""),
                "active": int(r.get("active") or 0), "last_run": r.get("last_run", ""), "last_status": r.get("last_status", ""),
                "last_message": last_message, "created_at": r.get("created_at", ""), "config": safe,
            })
        return out

    def watch_raw(self, watch_id: int, org_id: str | None = None) -> dict | None:
        if org_id is None:
            row = self._one("SELECT * FROM org_watches WHERE id=?", (int(watch_id),))
        else:
            row = self._one("SELECT * FROM org_watches WHERE id=? AND org_id=?", (int(watch_id), org_id))
        if not row:
            return None
        try:
            row["config_data"] = self._decrypt_config(row.get("config", ""))
        except Exception:
            row["config_data"] = {}
        return row

    def delete_watch(self, actor: dict, watch_id: int) -> None:
        self.require_write(actor)
        self._write("DELETE FROM org_watches WHERE id=? AND org_id=?", (int(watch_id), actor["org_id"]))

    def update_watch(self, watch_id: int, status: str, message: str = "", state: dict | None = None, last_run: str | None = None) -> None:
        last_run = last_run or _now()
        if state is None:
            self._write("UPDATE org_watches SET last_run=?, last_status=?, last_message=? WHERE id=?",
                        (last_run, status[:40], (message or "")[:400], int(watch_id)))
        else:
            self._write("UPDATE org_watches SET last_run=?, last_status=?, last_message=?, state=? WHERE id=?",
                        (last_run, status[:40], (message or "")[:400], json.dumps(state), int(watch_id)))

    def active_watches(self) -> list[dict]:
        rows = self._all("SELECT * FROM org_watches WHERE active=1 ORDER BY id")
        for r in rows:
            try:
                r["config_data"] = self._decrypt_config(r.get("config", ""))
            except Exception:
                r["config_data"] = {}
        return rows

    def run_watches(self, hold, online: bool = True, watch_id: int | None = None, org_id: str | None = None) -> list[dict]:
        from .watches import run_watch

        if watch_id is not None:
            w = self.watch_raw(watch_id, org_id)
            rows = [w] if w else []
        else:
            rows = self.active_watches()
        results = []
        for w in rows:
            org = self.get_org(w["org_id"])
            if not org:
                continue
            try:
                res = run_watch(hold, self, org, w, online=online)
                results.append({"watch_id": int(w["id"]), "org_id": w["org_id"], "kind": w["kind"], "ok": True, **res})
            except TeamError as exc:
                self.update_watch(w["id"], "error", str(exc))
                results.append({"watch_id": int(w["id"]), "org_id": w["org_id"], "kind": w["kind"], "ok": False, "error": str(exc)})
            except Exception as exc:
                msg = "%s: %s" % (type(exc).__name__, exc)
                self.update_watch(w["id"], "error", msg)
                results.append({"watch_id": int(w["id"]), "org_id": w["org_id"], "kind": w["kind"], "ok": False, "error": msg})
        return results

    # ----------------------------------------------------------------- alerts
    def add_alert(self, org_id: str, case_id: str, kind: str, severity: str, title: str, body: str, deliver: bool = True) -> dict:
        org = self.get_org(org_id)
        now = _now()
        delivery = ""
        if deliver and org and org.get("webhook_url"):
            delivery = self._send_webhook(org["webhook_url"], {
                "event": "hold.alert", "org_id": org_id, "org_name": org.get("name", ""), "case_id": case_id,
                "kind": kind, "severity": severity, "title": title, "body": body, "created_at": now,
                "text": "[%s] %s\n%s%s" % (severity, title, body or "", ("\nhttps://hold-woad.vercel.app/case/%s" % case_id) if case_id else ""),
                "report_url": "https://hold-woad.vercel.app/case/%s" % case_id if case_id else "",
            })
        if deliver and org and org.get("alert_email"):
            try:
                mail = mailer.send_alert_email(org, title, body, case_id)
                if mail.get("sent"):
                    delivery = (delivery + "; " if delivery else "") + "email sent"
                elif mail.get("skipped"):
                    delivery = (delivery + "; " if delivery else "") + "email skipped: %s" % mail["skipped"]
            except Exception as exc:
                delivery = (delivery + "; " if delivery else "") + "email failed: %s" % str(exc)[:160]
        aid = self._insert(
            "INSERT INTO org_alerts (org_id, case_id, kind, severity, title, body, delivery, created_at, read) VALUES (?,?,?,?,?,?,?,?,?)",
            (org_id, case_id or "", kind[:40], severity[:20], title[:300], (body or "")[:4000], delivery[:300], now, 0),
        )
        return {"id": aid, "org_id": org_id, "case_id": case_id, "kind": kind, "severity": severity, "title": title, "body": body, "delivery": delivery, "created_at": now}

    def _send_webhook(self, url: str, payload: dict) -> str:
        try:
            self._check_webhook_url(url)
            req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), method="POST",
                                         headers={"Content-Type": "application/json", "User-Agent": "Hold/1.0"})
            with urllib.request.urlopen(req, timeout=5) as resp:
                return "webhook %s" % getattr(resp, "status", 200)
        except Exception as exc:
            return "webhook failed: %s" % str(exc)[:180]

    def _alert_where(self, org_id: str, view: str = "all") -> tuple[str, tuple]:
        view = (view or "all").strip().lower()
        if view == "unread":
            return "org_id=? AND read=0 AND archived=0 AND deleted=0", (org_id,)
        if view == "archived":
            return "org_id=? AND archived=1 AND deleted=0", (org_id,)
        if view == "deleted":
            return "org_id=? AND deleted=1", (org_id,)
        return "org_id=? AND archived=0 AND deleted=0", (org_id,)

    def alerts(self, org_id: str, limit: int = 50, offset: int = 0, view: str = "all") -> list[dict]:
        where, params = self._alert_where(org_id, view)
        return self._all("SELECT * FROM org_alerts WHERE %s ORDER BY id DESC LIMIT ? OFFSET ?" % where,
                         params + (int(limit), max(0, int(offset or 0))))

    def alerts_count(self, org_id: str, view: str = "all") -> int:
        where, params = self._alert_where(org_id, view)
        row = self._one("SELECT COUNT(*) AS n FROM org_alerts WHERE %s" % where, params)
        return int(row["n"]) if row else 0

    def alert_counts(self, org_id: str) -> dict:
        row = self._one(
            "SELECT "
            "SUM(CASE WHEN archived=0 AND deleted=0 THEN 1 ELSE 0 END) AS all_n, "
            "SUM(CASE WHEN read=0 AND archived=0 AND deleted=0 THEN 1 ELSE 0 END) AS unread_n, "
            "SUM(CASE WHEN archived=1 AND deleted=0 THEN 1 ELSE 0 END) AS archived_n, "
            "SUM(CASE WHEN deleted=1 THEN 1 ELSE 0 END) AS deleted_n "
            "FROM org_alerts WHERE org_id=?", (org_id,))
        row = row or {}
        return {"all": int(row.get("all_n") or 0), "unread": int(row.get("unread_n") or 0),
                "archived": int(row.get("archived_n") or 0), "deleted": int(row.get("deleted_n") or 0)}

    def unread_alerts(self, org_id: str) -> int:
        row = self._one("SELECT COUNT(*) AS n FROM org_alerts WHERE org_id=? AND read=0 AND archived=0 AND deleted=0", (org_id,))
        return int(row["n"]) if row else 0

    def mark_alerts_read(self, actor: dict, alert_id: int | None = None) -> int:
        self.require_write(actor)
        if alert_id:
            return self._write("UPDATE org_alerts SET read=1 WHERE id=? AND org_id=? AND archived=0 AND deleted=0",
                               (int(alert_id), actor["org_id"]))
        return self._write("UPDATE org_alerts SET read=1 WHERE org_id=? AND read=0 AND archived=0 AND deleted=0",
                           (actor["org_id"],))

    def set_alert_state(self, actor: dict, alert_id: int, state: str) -> dict:
        """Archive, soft-delete or restore an alert without losing its record."""
        self.require_write(actor)
        row = self._one("SELECT * FROM org_alerts WHERE id=? AND org_id=?", (int(alert_id), actor["org_id"]))
        if not row:
            raise TeamError("Alert not found.", 404)
        now = _now()
        by = (actor.get("email") or "")[:200]
        if state == "archived":
            self._write("UPDATE org_alerts SET archived=1, archived_at=?, archived_by=? WHERE id=? AND org_id=?",
                        (now, by, int(alert_id), actor["org_id"]))
        elif state == "deleted":
            self._write("UPDATE org_alerts SET archived=1, deleted=1, archived_at=?, archived_by=? WHERE id=? AND org_id=?",
                        (now, by, int(alert_id), actor["org_id"]))
        else:
            self._write("UPDATE org_alerts SET archived=0, deleted=0, archived_at='', archived_by='' WHERE id=? AND org_id=?",
                        (int(alert_id), actor["org_id"]))
        return row

    def remove_trusted_sender(self, actor: dict, sender_id: int) -> dict:
        self.require_write(actor)
        row = self._one("SELECT * FROM trusted_senders WHERE id=? AND scope=?", (int(sender_id), actor["org_id"]))
        if not row:
            raise TeamError("Trusted sender not found.", 404)
        self._write("DELETE FROM trusted_senders WHERE id=? AND scope=?", (int(sender_id), actor["org_id"]))
        return row

    # ------------------------------------------------------------ audit events
    def log_event(self, org_id: str, actor: dict | None, action: str, target: str = "",
                  meta: dict | None = None, ip: str = "", evaluate: bool = True) -> dict:
        """Save one workspace audit event and run the Sigma rule pack on it."""
        if not org_id:
            return {}
        actor = actor or {}
        meta = dict(meta or {})
        now = _now()
        if action == "evidence.exported":
            since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 3600))
            row = self._one(
                "SELECT COUNT(*) AS n FROM org_events WHERE org_id=? AND actor_id=? AND action=? AND created_at>=?",
                (org_id, int(actor.get("id") or 0), action, since))
            meta["exports_last_hour"] = int(row["n"] if row else 0) + 1
        eid = self._insert(
            "INSERT INTO org_events (org_id, actor_id, actor_email, actor_name, actor_role, action, target, meta, ip, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (org_id, int(actor.get("id") or 0), (actor.get("email") or "").strip().lower()[:200],
             (actor.get("name") or "")[:120], (actor.get("role") or "")[:40], action[:80],
             (target or "")[:240], json.dumps(meta, sort_keys=True)[:4000], (ip or "")[:64], now),
        )
        event = {
            "id": eid, "org_id": org_id, "actor_id": int(actor.get("id") or 0),
            "actor_email": actor.get("email", ""), "actor_name": actor.get("name", ""),
            "actor_role": actor.get("role", ""), "action": action, "target": target,
            "ip": ip, "created_at": now, **meta,
        }
        matched = []
        if evaluate:
            try:
                from . import sigma_guard
                flat = dict(event)
                flat["meta"] = meta
                for rule in sigma_guard.match_event(flat):
                    matched.append({"id": rule["id"], "title": rule["title"], "level": rule["level"]})
                    severity = sigma_guard.alert_severity(rule)
                    if not severity:
                        continue
                    who = "%s <%s> (%s)" % (actor.get("name") or "Unknown", actor.get("email") or "unknown", actor.get("role") or "unknown")
                    body = "%s Rule: %s (%s, %s). Who: %s. Target: %s." % (
                        rule.get("description") or rule["title"], rule["title"], rule["id"], rule["level"],
                        who, target or "workspace")
                    self.add_alert(org_id, "", "sigma", severity,
                                   ("Insider risk: " + rule["title"])[:300], body[:4000])
            except Exception:
                pass
        event["sigma_matches"] = matched
        return event

    def _event_where(self, org_id: str, action_prefix: str = "", q: str = "") -> tuple[str, list]:
        where = ["org_id=?"]
        params: list = [org_id]
        if action_prefix:
            where.append("action LIKE ?")
            params.append(action_prefix + "%")
        q = (q or "").strip()[:100]
        if q:
            where.append("(action LIKE ? OR target LIKE ? OR actor_email LIKE ? OR actor_name LIKE ? OR meta LIKE ?)")
            like = "%" + q + "%"
            params.extend([like, like, like, like, like])
        return " AND ".join(where), params

    def events(self, org_id: str, limit: int = 20, offset: int = 0, action_prefix: str = "", q: str = "") -> list[dict]:
        where, params = self._event_where(org_id, action_prefix, q)
        rows = self._all("SELECT * FROM org_events WHERE " + where + " ORDER BY id DESC LIMIT ? OFFSET ?",
                         (*params, int(limit), max(0, int(offset or 0))))
        out = []
        for r in rows:
            try:
                r["meta_data"] = json.loads(r.get("meta") or "{}")
            except Exception:
                r["meta_data"] = {}
            out.append(r)
        return out

    def events_count(self, org_id: str, action_prefix: str = "", q: str = "") -> int:
        where, params = self._event_where(org_id, action_prefix, q)
        row = self._one("SELECT COUNT(*) AS n FROM org_events WHERE " + where, tuple(params))
        return int(row["n"]) if row else 0

    # ------------------------------------------------------------- backups
    def _backup_encrypt(self, payload: dict) -> str:
        raw = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
        import zlib
        packed = zlib.compress(raw, 6)
        nonce = secrets.token_bytes(12)
        ct = AESGCM(self.key).encrypt(nonce, packed, b"hold-backup-v1")
        return base64.b64encode(nonce + ct).decode("ascii")

    def _backup_decrypt(self, blob: str) -> dict:
        import zlib
        raw = base64.b64decode(blob.encode("ascii"))
        packed = AESGCM(self.key).decrypt(raw[:12], raw[12:], b"hold-backup-v1")
        return json.loads(zlib.decompress(packed).decode("utf-8"))

    def backup_create(self, org_id: str, actor: dict | None, label: str = "", auto: bool = False) -> dict:
        org = self.get_org(org_id)
        if not org:
            raise TeamError("Workspace not found.", 404)
        org = {k: org.get(k) for k in ("id", "name", "email", "plan", "webhook_url", "alert_email", "created_at")}
        data = {
            "version": 1,
            "created_at": _now(),
            "org": org,
            "members": self._all("SELECT email, name, role, salt, pw_hash, created_at FROM org_users WHERE org_id=? ORDER BY id", (org_id,)),
            "api_keys": self._all("SELECT name, prefix, key_hash, created_at, last_used, active FROM org_api_keys WHERE org_id=? ORDER BY id", (org_id,)),
            "watches": self._all("SELECT kind, label, config, active, last_run, last_status, last_message, state, created_at FROM org_watches WHERE org_id=? ORDER BY id", (org_id,)),
            "suppliers": self._all("SELECT id, org_id, name, domain, email, bank, account, phone, created_at FROM suppliers WHERE org_id=? ORDER BY id", (org_id,)),
            "calls": self._all("SELECT supplier_id, case_id, outcome, notes, created_at FROM supplier_calls WHERE supplier_id IN (SELECT id FROM suppliers WHERE org_id=?) ORDER BY id", (org_id,)),
            "trusted_senders": self._all("SELECT scope, email, domain, created_by, created_at FROM trusted_senders WHERE scope=? ORDER BY id", (org_id,)),
        }
        blob = self._backup_encrypt(data)
        label = (label or "").strip()[:80] or ("Automatic snapshot" if auto else "Manual backup")
        created_by = (actor or {}).get("email", "system") if actor else "system"
        bid = self._insert(
            "INSERT INTO org_backups (org_id, label, created_by, created_at, size, auto, data) VALUES (?,?,?,?,?,?,?)",
            (org_id, label, created_by, _now(), len(blob), 1 if auto else 0, blob),
        )
        # keep the 10 latest automatic snapshots and 30 manual snapshots
        for flag, keep in ((1, 10), (0, 30)):
            rows = self._all("SELECT id FROM org_backups WHERE org_id=? AND auto=? ORDER BY id DESC", (org_id, flag))
            for r in rows[keep:]:
                self._write("DELETE FROM org_backups WHERE id=? AND org_id=?", (r["id"], org_id))
        row = self._one("SELECT id, org_id, label, created_by, created_at, size, auto FROM org_backups WHERE id=?", (bid,))
        return row or {"id": bid, "org_id": org_id, "label": label, "created_by": created_by, "size": len(blob), "auto": 1 if auto else 0}

    def backup_list(self, org_id: str, limit: int = 40) -> list[dict]:
        return self._all(
            "SELECT id, org_id, label, created_by, created_at, size, auto FROM org_backups WHERE org_id=? ORDER BY id DESC LIMIT ?",
            (org_id, int(limit)),
        )

    def backup_data(self, org_id: str, backup_id: int) -> dict:
        row = self._one("SELECT data, org_id FROM org_backups WHERE id=? AND org_id=?", (int(backup_id), org_id))
        if not row:
            raise TeamError("Backup not found.", 404)
        return self._backup_decrypt(row["data"])

    def backup_restore(self, org_id: str, backup_id: int, actor: dict) -> dict:
        if not actor or actor.get("role") != "owner" or actor.get("org_id") != org_id:
            raise TeamError("Only the workspace owner can restore a backup.", 403)
        data = self.backup_data(org_id, backup_id)
        if data.get("version") != 1:
            raise TeamError("This backup version is not supported.")
        # keep a safety copy of the current state before any change
        self.backup_create(org_id, actor, "Before restore", auto=True)
        org = data.get("org") or {}
        self._write("UPDATE orgs SET name=?, webhook_url=?, alert_email=? WHERE id=?",
                    (str(org.get("name", ""))[:120], str(org.get("webhook_url", ""))[:500], str(org.get("alert_email", ""))[:200], org_id))
        # members: restore roles and passwords, add missing, remove extra accounts except current owner
        members = data.get("members") or []
        keep_emails = {(m.get("email") or "").lower() for m in members}
        for m in members:
            email = (m.get("email") or "").strip().lower()
            if not email:
                continue
            existing = self._one("SELECT id, org_id FROM org_users WHERE email=?", (email,))
            if existing:
                if existing["org_id"] != org_id:
                    continue
                self._write("UPDATE org_users SET name=?, role=?, salt=?, pw_hash=? WHERE id=? AND org_id=?",
                            (str(m.get("name", ""))[:120], str(m.get("role", "viewer")), m.get("salt", ""), m.get("pw_hash", ""), existing["id"], org_id))
            else:
                self._write("INSERT INTO org_users (org_id, email, name, role, salt, pw_hash, created_at) VALUES (?,?,?,?,?,?,?)",
                            (org_id, email, str(m.get("name", ""))[:120], str(m.get("role", "viewer")), m.get("salt", ""), m.get("pw_hash", ""), m.get("created_at") or _now()))
        for cur in self._all("SELECT id, email FROM org_users WHERE org_id=?", (org_id,)):
            if cur["id"] == actor.get("id"):
                continue
            if (cur.get("email") or "").lower() not in keep_emails:
                self._write("DELETE FROM org_users WHERE id=? AND org_id=?", (cur["id"], org_id))
        # api keys
        self._write("DELETE FROM org_api_keys WHERE org_id=?", (org_id,))
        for k in data.get("api_keys") or []:
            self._write("INSERT INTO org_api_keys (org_id, name, prefix, key_hash, created_at, last_used, active) VALUES (?,?,?,?,?,?,?)",
                        (org_id, k.get("name", ""), k.get("prefix", ""), k.get("key_hash", ""), k.get("created_at") or _now(), k.get("last_used", ""), int(k.get("active", 1))))
        # watches
        self._write("DELETE FROM org_watches WHERE org_id=?", (org_id,))
        for w in data.get("watches") or []:
            self._write("INSERT INTO org_watches (org_id, kind, label, config, active, last_run, last_status, last_message, state, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                        (org_id, w.get("kind", ""), w.get("label", ""), w.get("config", ""), int(w.get("active", 1)), w.get("last_run", ""), w.get("last_status", ""), w.get("last_message", ""), w.get("state", "{}"), w.get("created_at") or _now()))
        # suppliers and calls
        existing_sups = self._all("SELECT id FROM suppliers WHERE org_id=?", (org_id,))
        for sup in existing_sups:
            self._write("DELETE FROM supplier_calls WHERE supplier_id=?", (sup["id"],))
        self._write("DELETE FROM suppliers WHERE org_id=?", (org_id,))
        id_map: dict = {}
        for sup in data.get("suppliers") or []:
            new_id = self._insert(
                "INSERT INTO suppliers (org_id, name, domain, email, bank, account, phone, created_at) VALUES (?,?,?,?,?,?,?,?)",
                (org_id, sup.get("name", "Supplier"), sup.get("domain", ""), sup.get("email", ""), sup.get("bank", ""), sup.get("account", ""), sup.get("phone", ""), sup.get("created_at") or _now()),
            )
            id_map[sup.get("id")] = new_id
        for call in data.get("calls") or []:
            sid = id_map.get(call.get("supplier_id"))
            if sid:
                self._write("INSERT INTO supplier_calls (supplier_id, case_id, outcome, notes, created_at) VALUES (?,?,?,?,?)",
                            (sid, call.get("case_id", ""), call.get("outcome", "other"), call.get("notes", ""), call.get("created_at") or _now()))
        # trusted senders for this workspace
        self._write("DELETE FROM trusted_senders WHERE scope=?", (org_id,))
        for t in data.get("trusted_senders") or []:
            self._write("INSERT INTO trusted_senders (scope, email, domain, created_by, created_at) VALUES (?,?,?,?,?)",
                        (org_id, t.get("email", ""), t.get("domain", ""), t.get("created_by", ""), t.get("created_at") or _now()))
        return {"members": len(members), "suppliers": len(data.get("suppliers") or []),
                "watches": len(data.get("watches") or []), "api_keys": len(data.get("api_keys") or [])}

    # ------------------------------------------------------------ security desk
    def _case_ref(self, now: str) -> str:
        day = now[:10].replace("-", "")
        for _ in range(20):
            ref = "SC-%s-%s" % (day, secrets.token_hex(2).upper())
            if not self._one("SELECT 1 AS x FROM org_cases WHERE ref=?", (ref,)):
                return ref
        raise TeamError("Could not make a case reference. Try again.", 500)

    def _case_event(self, org_id: str, ref: str, kind: str, source: str, summary: str,
                    meta: dict | None = None, actor_email: str = "", ext_id: str = "") -> int:
        return self._insert(
            "INSERT INTO org_case_events (org_id, ref, kind, source, ext_id, summary, meta, actor_email, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (org_id, ref, (kind or "finding")[:20], (source or "")[:20], (ext_id or "")[:200],
             (summary or "")[:2000], json.dumps(meta or {}, sort_keys=True)[:4000], (actor_email or "")[:200], _now()),
        )

    def _iso_due(self, severity: str) -> str:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + DUE_HOURS.get(severity, 72) * 3600))

    def seccase_open_or_update(self, org_id: str, title: str, severity: str = "medium", source: str = "",
                               entities=None, summary: str = "", meta: dict | None = None,
                               actor_email: str = "", ext_id: str = "", auto: int = 0) -> dict:
        """Open a case, or join one at the same linked item, and add the finding to its timeline."""
        if not self.get_org(org_id):
            raise TeamError("Workspace not found.", 404)
        severity = (severity or "medium").strip().lower()
        if severity not in SEVERITIES:
            severity = "medium"
        source = (source or "manual").strip().lower()[:20]
        title = (title or "").strip()[:200] or "Untitled case"
        ents = normalize_entities(entities)
        now = _now()
        if ext_id:
            seen = self._one("SELECT ref FROM org_case_events WHERE org_id=? AND source=? AND ext_id=?",
                             (org_id, source, ext_id[:200]))
            if seen:
                return {"ref": seen["ref"], "created": False, "duplicate": True, "severity": severity}
        match = None
        hits: list[str] = []
        for row in self._all("SELECT * FROM org_cases WHERE org_id=? AND status!='closed' ORDER BY id DESC LIMIT 500", (org_id,)):
            try:
                row_ents = json.loads(row.get("entities") or "{}")
            except Exception:
                row_ents = {}
            found = shared_entities(ents, row_ents)
            if found:
                match, hits = row, found
                break
        if match:
            ref = match["ref"]
            try:
                prev_ents = json.loads(match.get("entities") or "{}")
            except Exception:
                prev_ents = {}
            new_ents = merge_entities(prev_ents, ents)
            new_sev = severity if SEV_RANK[severity] > SEV_RANK.get((match.get("severity") or "medium"), 2) else match.get("severity") or "medium"
            due = match.get("due_at") or self._iso_due(new_sev)
            if new_sev != match.get("severity"):
                due = min(due, self._iso_due(new_sev)) if due else self._iso_due(new_sev)
            self._write(
                "UPDATE org_cases SET entities=?, severity=?, due_at=?, updated_at=? WHERE org_id=? AND ref=?",
                (json.dumps(new_ents, sort_keys=True), new_sev, due, now, org_id, ref))
            self._case_event(org_id, ref, "finding", source, summary or title, meta, actor_email, ext_id)
            return {"ref": ref, "created": False, "duplicate": False, "severity": new_sev, "merged_on": hits[:5]}
        ref = self._case_ref(now)
        due = self._iso_due(severity)
        self._write(
            "INSERT INTO org_cases (org_id, ref, title, summary, severity, status, owner, due_at, source, entities, auto, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (org_id, ref, title, (summary or "")[:2000], severity, "new", "", due, source,
             json.dumps(ents, sort_keys=True), 1 if auto else 0, now, now))
        self._case_event(org_id, ref, "finding", source, summary or title, meta, actor_email, ext_id)
        return {"ref": ref, "created": True, "duplicate": False, "severity": severity}

    def _case_row(self, org_id: str, ref: str) -> dict:
        row = self._one("SELECT * FROM org_cases WHERE org_id=? AND ref=?", (org_id, (ref or "").strip().upper()))
        if not row:
            raise TeamError("Case not found.", 404)
        try:
            row["ents"] = normalize_entities(json.loads(row.get("entities") or "{}"))
        except Exception:
            row["ents"] = normalize_entities({})
        return row

    def seccase_get(self, org_id: str, ref: str) -> dict:
        row = self._case_row(org_id, ref)
        events = self._all("SELECT * FROM org_case_events WHERE org_id=? AND ref=? ORDER BY id DESC LIMIT 300", (org_id, row["ref"]))
        for e in events:
            try:
                e["meta_data"] = json.loads(e.get("meta") or "{}")
            except Exception:
                e["meta_data"] = {}
        row["events"] = events
        row["actions"] = self._all("SELECT * FROM org_actions WHERE org_id=? AND case_ref=? ORDER BY id DESC LIMIT 50", (org_id, row["ref"]))
        return row

    def _case_where(self, org_id: str, status: str = "", severity: str = "", owner: str = "", source: str = "", q: str = "") -> tuple[str, list]:
        where = ["org_id=?"]
        params: list = [org_id]
        if status == "open":
            where.append("status!='closed'")
        elif status in CASE_STATUSES:
            where.append("status=?")
            params.append(status)
        if severity in SEVERITIES:
            where.append("severity=?")
            params.append(severity)
        if owner == "unassigned":
            where.append("(owner='' OR owner IS NULL)")
        elif owner:
            where.append("owner=?")
            params.append(owner.strip().lower())
        if source in CASE_SOURCES:
            where.append("source=?")
            params.append(source)
        q = (q or "").strip()[:80]
        if q:
            like = "%" + q + "%"
            where.append("(ref LIKE ? OR title LIKE ? OR summary LIKE ? OR entities LIKE ?)")
            params.extend([like, like, like, like])
        return " AND ".join(where), params

    def seccase_list(self, org_id: str, limit: int = 20, offset: int = 0, status: str = "",
                     severity: str = "", owner: str = "", source: str = "", q: str = "") -> list[dict]:
        where, params = self._case_where(org_id, status, severity, owner, source, q)
        rows = self._all(
            "SELECT * FROM org_cases WHERE %s ORDER BY CASE WHEN status='closed' THEN 1 ELSE 0 END, "
            "updated_at DESC, id DESC LIMIT ? OFFSET ?" % where,
            (*params, int(limit), max(0, int(offset or 0))))
        for r in rows:
            try:
                r["ents"] = normalize_entities(json.loads(r.get("entities") or "{}"))
            except Exception:
                r["ents"] = normalize_entities({})
        return rows

    def seccase_count(self, org_id: str, status: str = "", severity: str = "", owner: str = "",
                      source: str = "", q: str = "") -> int:
        where, params = self._case_where(org_id, status, severity, owner, source, q)
        row = self._one("SELECT COUNT(*) AS n FROM org_cases WHERE %s" % where, tuple(params))
        return int(row["n"]) if row else 0

    def seccase_counts(self, org_id: str) -> dict:
        row = self._one(
            "SELECT "
            "SUM(CASE WHEN status!='closed' THEN 1 ELSE 0 END) AS open_n, "
            "SUM(CASE WHEN status='new' THEN 1 ELSE 0 END) AS new_n, "
            "SUM(CASE WHEN status='triaged' THEN 1 ELSE 0 END) AS triaged_n, "
            "SUM(CASE WHEN status='contained' THEN 1 ELSE 0 END) AS contained_n, "
            "SUM(CASE WHEN status='closed' THEN 1 ELSE 0 END) AS closed_n, "
            "SUM(CASE WHEN status!='closed' AND severity='critical' THEN 1 ELSE 0 END) AS critical_n, "
            "SUM(CASE WHEN status!='closed' AND severity='high' THEN 1 ELSE 0 END) AS high_n "
            "FROM org_cases WHERE org_id=?", (org_id,))
        row = row or {}
        out = {k: int(row.get(k) or 0) for k in ("open_n", "new_n", "triaged_n", "contained_n", "closed_n", "critical_n", "high_n")}
        out["all"] = out["open_n"] + out["closed_n"]
        return out

    def seccase_update(self, actor: dict, ref: str, status: str | None = None, severity: str | None = None,
                       owner: str | None = None, due_at: str | None = None) -> dict:
        self.require_write(actor)
        org_id = actor["org_id"]
        row = self._case_row(org_id, ref)
        now = _now()
        changes: list[str] = []
        meta: dict = {}
        new_status = (status or row.get("status") or "new").strip().lower()
        new_severity = (severity or row.get("severity") or "medium").strip().lower()
        new_owner = ((row.get("owner") or "") if owner is None else owner.strip().lower())
        new_due = (row.get("due_at") or "") if due_at is None else due_at.strip()[:40]
        if new_status not in CASE_STATUSES:
            raise TeamError("Unknown case status.")
        if new_severity not in SEVERITIES:
            raise TeamError("Unknown severity.")
        if new_owner:
            member = self._one("SELECT id FROM org_users WHERE org_id=? AND email=?", (org_id, new_owner))
            if not member:
                raise TeamError("Assign the case to a team member or leave it unassigned.")
        if new_due and not re.match(r"^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2})?Z?)?$", new_due):
            raise TeamError("Use a date like 2026-12-24 or leave it empty.")
        if new_due and len(new_due) == 10:
            new_due += "T23:59:00Z"
        if new_status != row.get("status"):
            changes.append("status %s to %s" % (row.get("status"), new_status))
            meta["from_status"], meta["to_status"] = row.get("status"), new_status
        if new_severity != row.get("severity"):
            changes.append("severity %s to %s" % (row.get("severity"), new_severity))
        if new_owner != (row.get("owner") or ""):
            changes.append("owner %s to %s" % (row.get("owner") or "unassigned", new_owner or "unassigned"))
        if new_due != (row.get("due_at") or ""):
            changes.append("due time set to %s" % (new_due or "none"))
        closed_at = row.get("closed_at") or ""
        if new_status == "closed" and row.get("status") != "closed":
            closed_at = now
        elif new_status != "closed":
            closed_at = ""
        if changes:
            self._write(
                "UPDATE org_cases SET status=?, severity=?, owner=?, due_at=?, closed_at=?, updated_at=? WHERE org_id=? AND ref=?",
                (new_status, new_severity, new_owner, new_due, closed_at, now, org_id, row["ref"]))
            self._case_event(org_id, row["ref"], "status", "user", "; ".join(changes).capitalize() + ".",
                             meta, actor.get("email", ""))
        return self._case_row(org_id, row["ref"])

    def seccase_note(self, actor: dict, ref: str, text: str) -> dict:
        self.require_write(actor)
        org_id = actor["org_id"]
        row = self._case_row(org_id, ref)
        note = (text or "").strip()
        if not note:
            raise TeamError("Type a note first.")
        self._case_event(org_id, row["ref"], "note", "user", note[:2000], {}, actor.get("email", ""))
        self._write("UPDATE org_cases SET updated_at=? WHERE org_id=? AND ref=?", (_now(), org_id, row["ref"]))
        return row

    def seccase_add_action(self, actor: dict | None, org_id: str, ref: str, action: str, target: str = "",
                           params: dict | None = None) -> dict:
        action = (action or "").strip().lower()
        if action not in ALL_ACTIONS:
            raise TeamError("Unknown response action.")
        row = self._case_row(org_id, ref)
        who = (actor or {}).get("email", "") or "system"
        channel = "cloud" if action in CLOUD_ACTIONS else "edge"
        data = dict(params or {})
        data["channel"] = channel
        needs = action in APPROVAL_ACTIONS
        status = "pending_approval" if needs else "queued"
        aid = self._insert(
            "INSERT INTO org_actions (org_id, case_ref, action, target, params, status, requested_by, created_at) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (org_id, row["ref"], action, (target or "").strip()[:200], json.dumps(data, sort_keys=True)[:2000],
             status, who[:200], _now()))
        where = (target or "the company").strip()[:160]
        phrase = ACTION_PHRASES.get(action, action.replace("_", " "))
        if needs:
            text = "Approval needed: %s on %s." % (phrase, where)
        elif channel == "cloud":
            text = "Running: %s on %s." % (phrase, where)
        else:
            text = "Queued: %s on %s." % (phrase, where)
        self._case_event(org_id, row["ref"], "action", "user", text,
                         {"action_id": aid, "action": action, "target": target or "", "status": status, "channel": channel}, who)
        return self._one("SELECT * FROM org_actions WHERE id=?", (aid,)) or {"id": aid}

    def action_get(self, org_id: str, action_id: int) -> dict:
        row = self._one("SELECT * FROM org_actions WHERE id=? AND org_id=?", (int(action_id), org_id))
        if not row:
            raise TeamError("Action not found.", 404)
        try:
            row["params_data"] = json.loads(row.get("params") or "{}")
        except Exception:
            row["params_data"] = {}
        return row

    def action_approve(self, actor: dict, action_id: int, approve: bool = True, reason: str = "") -> dict:
        """Owner or admin approves or rejects a pending action. Returns the updated row."""
        self.require_manage(actor)
        row = self.action_get(actor["org_id"], action_id)
        if row.get("status") != "pending_approval":
            raise TeamError("This action is not waiting for approval.")
        by = (actor.get("email") or "")[:200]
        where = (row.get("target") or "the company")
        if approve:
            if row["action"] in EDGE_ACTIONS:
                self._write("UPDATE org_actions SET status='queued', result=? WHERE id=? AND org_id=?",
                            ("Approved by %s." % by, int(action_id), actor["org_id"]))
            else:
                self._write("UPDATE org_actions SET status='queued', result=? WHERE id=? AND org_id=?",
                            ("Approved by %s." % by, int(action_id), actor["org_id"]))
            self._case_event(actor["org_id"], row.get("case_ref") or "", "approval", "user",
                             "Approved: %s on %s." % (ACTION_PHRASES.get(row["action"], row["action"]), where),
                             {"action_id": int(action_id), "approved": True}, by)
        else:
            why = (reason or "No reason given").strip()[:300]
            self._write("UPDATE org_actions SET status='rejected', done_at=?, result=? WHERE id=? AND org_id=?",
                        (_now(), ("Rejected by %s: %s" % (by, why))[:1000], int(action_id), actor["org_id"]))
            self._case_event(actor["org_id"], row.get("case_ref") or "", "approval", "user",
                             "Rejected: %s on %s: %s" % (ACTION_PHRASES.get(row["action"], row["action"]), row.get("target") or "the company", why),
                             {"action_id": int(action_id), "approved": False}, by)
        return self.action_get(actor["org_id"], action_id)

    def action_finish(self, org_id: str, action_id: int, ok: bool, result: str = "") -> dict:
        """Record the result of a cloud action (or an Edge action executed after approval)."""
        row = self.action_get(org_id, action_id)
        now = _now()
        self._write("UPDATE org_actions SET status=?, done_at=?, result=? WHERE id=? AND org_id=?",
                    ("done" if ok else "failed", now, (result or "")[:1000], int(action_id), org_id))
        if row.get("case_ref"):
            self._case_event(org_id, row["case_ref"], "action_result", "server",
                             "%s on %s: %s. %s" % (ACTION_NAMES.get(row["action"], row["action"].replace("_", " ")),
                                                  row.get("target") or "company", "done" if ok else "failed",
                                                  (result or "")[:300]),
                             {"action_id": int(action_id), "action": row["action"], "ok": bool(ok), "result": (result or "")[:400]},
                             "hold")
        return self.action_get(org_id, action_id)

    def seccase_export(self, org_id: str, **filters) -> list[dict]:
        rows = self.seccase_list(org_id, limit=100000, offset=0, **filters)
        out = []
        for r in rows:
            out.append({"ref": r["ref"], "title": r["title"], "severity": r["severity"], "status": r["status"],
                        "owner": r["owner"], "source": r["source"], "due_at": r["due_at"],
                        "created_at": r["created_at"], "updated_at": r["updated_at"],
                        "hosts": "; ".join(r["ents"]["hosts"]), "users": "; ".join(r["ents"]["users"]),
                        "ips": "; ".join(r["ents"]["ips"]), "senders": "; ".join(r["ents"]["senders"]),
                        "domains": "; ".join(r["ents"]["domains"]), "phones": "; ".join(r["ents"]["phones"])})
        return out

    # ---------------------------------------------------- edge agents and actions
    def agent_heartbeat(self, org_id: str, agent_id: str, hostname: str = "", os_name: str = "",
                        ip: str = "", version: str = "") -> dict:
        agent_id = (agent_id or "").strip()[:120]
        if not agent_id:
            raise TeamError("agent_id is required.")
        if not self.get_org(org_id):
            raise TeamError("Workspace not found.", 404)
        now = _now()
        row = self._one("SELECT id FROM org_agents WHERE org_id=? AND agent_id=?", (org_id, agent_id))
        vals = ((hostname or "")[:200], (os_name or "")[:120], (ip or "")[:64], (version or "")[:60], now)
        if row:
            self._write("UPDATE org_agents SET hostname=?, os=?, ip=?, version=?, status='online', last_seen=? WHERE org_id=? AND agent_id=?",
                        vals + (org_id, agent_id))
        else:
            self._write("INSERT INTO org_agents (org_id, agent_id, hostname, os, ip, version, status, last_seen, created_at) "
                        "VALUES (?,?,?,?,?,?,?,?,?)",
                        (org_id, agent_id) + vals[:4] + ("online", now, now))
        return self._one("SELECT * FROM org_agents WHERE org_id=? AND agent_id=?", (org_id, agent_id)) or {}

    def agents(self, org_id: str) -> list[dict]:
        return self._all("SELECT * FROM org_agents WHERE org_id=? ORDER BY hostname, id", (org_id,))

    def actions_pending(self, org_id: str, target: str = "") -> list[dict]:
        target = (target or "").strip().lower()
        rows = self._all("SELECT * FROM org_actions WHERE org_id=? AND status='queued' ORDER BY id LIMIT 50", (org_id,))
        out = []
        for r in rows:
            if r.get("action") not in EDGE_ACTIONS:
                continue
            row_target = (r.get("target") or "").strip().lower()
            if row_target and target and row_target != target:
                continue
            self._write("UPDATE org_actions SET status='dispatched', dispatched_at=? WHERE id=? AND org_id=? AND status='queued'",
                        (_now(), r["id"], org_id))
            r["status"] = "dispatched"
            try:
                r["params_data"] = json.loads(r.get("params") or "{}")
            except Exception:
                r["params_data"] = {}
            out.append(r)
        return out

    def action_result(self, org_id: str, action_id: int, ok: bool, result: str = "") -> dict:
        row = self._one("SELECT * FROM org_actions WHERE id=? AND org_id=?", (int(action_id), org_id))
        if not row:
            raise TeamError("Action not found.", 404)
        now = _now()
        self._write("UPDATE org_actions SET status=?, done_at=?, result=? WHERE id=? AND org_id=?",
                    ("done" if ok else "failed", now, (result or "")[:1000], int(action_id), org_id))
        if row.get("case_ref"):
            self._case_event(org_id, row["case_ref"], "action_result", "server",
                             "%s on %s: %s." % (ACTION_NAMES.get(row["action"], row["action"].replace("_", " ")),
                                                  row.get("target") or "company", "done" if ok else "failed"),
                             {"action_id": int(action_id), "action": row["action"], "ok": bool(ok), "result": (result or "")[:400]},
                             "edge")
        return self._one("SELECT * FROM org_actions WHERE id=?", (int(action_id),)) or row

    # ------------------------------------------------------------ security desk extras
    def desk_settings(self, org_id: str) -> dict:
        row = self._one("SELECT * FROM org_desk WHERE org_id=?", (org_id,)) or {}
        token = ""
        if row.get("github_token"):
            try:
                token = self._decrypt_config(row["github_token"]).get("token", "")
            except Exception:
                token = ""
        return {
            "org_id": org_id,
            "dry_run": True if not row else bool(int(row.get("dry_run") if row.get("dry_run") is not None else 1)),
            "on_call_email": row.get("on_call_email", "") or "",
            "escalation_minutes": int(row.get("escalation_minutes") or 15),
            "digest_hour": int(row.get("digest_hour") if row.get("digest_hour") is not None else 8),
            "leak_terms": row.get("leak_terms", "") or "",
            "github_token_set": bool(token),
            "github_token": token,
            "updated_at": row.get("updated_at", "") or "",
        }

    def desk_update(self, actor: dict, dry_run=None, on_call_email: str | None = None,
                    escalation_minutes=None, digest_hour=None, leak_terms: str | None = None,
                    github_token: str | None = None) -> dict:
        self.require_write(actor)
        org_id = actor["org_id"]
        cur = self.desk_settings(org_id)
        if dry_run is not None:
            cur["dry_run"] = bool(dry_run)
        if on_call_email is not None:
            email = (on_call_email or "").strip()[:200]
            if email and not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
                raise TeamError("Type a valid on-call email address.")
            cur["on_call_email"] = email
        if escalation_minutes is not None:
            try:
                mins = int(escalation_minutes)
            except (TypeError, ValueError):
                raise TeamError("Escalation delay must be a number of minutes.")
            if mins < 1 or mins > 1440:
                raise TeamError("Escalation delay must be between 1 and 1440 minutes.")
            cur["escalation_minutes"] = mins
        if digest_hour is not None:
            try:
                hr = int(digest_hour)
            except (TypeError, ValueError):
                raise TeamError("Digest hour must be a number from 0 to 23.")
            if hr < 0 or hr > 23:
                raise TeamError("Digest hour must be a number from 0 to 23.")
            cur["digest_hour"] = hr
        if leak_terms is not None:
            terms = [t.strip().lower() for t in re.split(r"[,\n]", leak_terms or "") if t.strip()]
            cur["leak_terms"] = ", ".join(dict.fromkeys(terms))[:1000]
        token = cur.get("github_token", "")
        if github_token is not None and (github_token or "").strip():
            token = (github_token or "").strip()
        enc = self._encrypt_config({"token": token}) if token else ""
        now = _now()
        exists = self._one("SELECT org_id FROM org_desk WHERE org_id=?", (org_id,))
        vals = (1 if cur["dry_run"] else 0, cur["on_call_email"], cur["escalation_minutes"], cur["digest_hour"],
                cur["leak_terms"], enc, now)
        if exists:
            self._write("UPDATE org_desk SET dry_run=?, on_call_email=?, escalation_minutes=?, digest_hour=?, leak_terms=?, github_token=?, updated_at=? WHERE org_id=?",
                        vals + (org_id,))
        else:
            self._write("INSERT INTO org_desk (dry_run, on_call_email, escalation_minutes, digest_hour, leak_terms, github_token, updated_at, org_id) VALUES (?,?,?,?,?,?,?,?)",
                        vals + (org_id,))
        return self.desk_settings(org_id)

    def vulns_upsert(self, org_id: str, rows: list[dict]) -> int:
        if not self.get_org(org_id):
            raise TeamError("Workspace not found.", 404)
        now = _now()
        n = 0
        for item in (rows or [])[:500]:
            if not isinstance(item, dict):
                continue
            host = str(item.get("host") or item.get("hostname") or "").strip().lower()[:200]
            cve = str(item.get("cve") or "").strip().upper()[:60]
            pkg = str(item.get("package") or "").strip()[:200]
            ver = str(item.get("version") or "").strip()[:120]
            if not host or not (cve or pkg):
                continue
            sev = str(item.get("severity") or "medium").strip().lower()
            if sev not in SEVERITIES:
                sev = "medium"
            status = str(item.get("status") or "open").strip().lower()[:30]
            detected = str(item.get("detected_at") or now).strip()[:40]
            ext = str(item.get("ext_id") or ("%s|%s|%s|%s" % (host, cve, pkg, ver)))[:300]
            old = self._one("SELECT id FROM org_vulns WHERE org_id=? AND ext_id=?", (org_id, ext))
            if old:
                self._write("UPDATE org_vulns SET host=?, cve=?, package=?, version=?, severity=?, status=?, detected_at=?, updated_at=? WHERE id=? AND org_id=?",
                            (host, cve, pkg, ver, sev, status, detected, now, old["id"], org_id))
            else:
                self._write("INSERT INTO org_vulns (org_id, ext_id, host, cve, package, version, severity, status, detected_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                            (org_id, ext, host, cve, pkg, ver, sev, status, detected, now))
                n += 1
        return n

    def _vuln_where(self, org_id: str, severity: str = "", q: str = "", status: str = "") -> tuple[str, list]:
        where = ["org_id=?"]
        params: list = [org_id]
        if severity in SEVERITIES:
            where.append("severity=?")
            params.append(severity)
        if status:
            where.append("status=?")
            params.append(status)
        if q:
            like = "%" + q.strip()[:80] + "%"
            where.append("(host LIKE ? OR cve LIKE ? OR package LIKE ? OR version LIKE ?)")
            params.extend([like, like, like, like])
        return " AND ".join(where), params

    def vulns_list(self, org_id: str, limit: int = 50, offset: int = 0, severity: str = "", q: str = "",
                   status: str = "") -> list[dict]:
        where, params = self._vuln_where(org_id, severity, q, status)
        return self._all(
            "SELECT * FROM org_vulns WHERE %s ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, updated_at DESC LIMIT ? OFFSET ?" % where,
            tuple(params) + (int(limit), max(0, int(offset or 0))))

    def vulns_count(self, org_id: str, severity: str = "", q: str = "", status: str = "") -> int:
        where, params = self._vuln_where(org_id, severity, q, status)
        row = self._one("SELECT COUNT(*) AS n FROM org_vulns WHERE %s" % where, tuple(params))
        return int(row["n"]) if row else 0

    def vulns_counts(self, org_id: str) -> dict:
        row = self._one("SELECT " + ", ".join("SUM(CASE WHEN severity='%s' THEN 1 ELSE 0 END) AS %s_n" % (s, s) for s in SEVERITIES) +
                        " FROM org_vulns WHERE org_id=?", (org_id,)) or {}
        out = {s: int(row.get(s + "_n") or 0) for s in SEVERITIES}
        out["all"] = sum(out.values())
        return out

    def leaks_upsert(self, org_id: str, hits: list[dict]) -> list[dict]:
        now = _now()
        new: list[dict] = []
        for h in (hits or [])[:100]:
            term = str(h.get("term") or "").strip().lower()[:200]
            repo = str(h.get("repo") or "").strip()[:200]
            path = str(h.get("path") or "").strip()[:300]
            if not term or not repo:
                continue
            old = self._one("SELECT id FROM org_leaks WHERE org_id=? AND term=? AND repo=? AND path=?", (org_id, term, repo, path))
            if old:
                continue
            lid = self._insert("INSERT INTO org_leaks (org_id, term, repo, path, url, excerpt, status, found_at) VALUES (?,?,?,?,?,?,?,?)",
                               (org_id, term, repo, path, str(h.get("url") or "")[:300], str(h.get("excerpt") or "")[:500], "new", now))
            new.append({"id": lid, "term": term, "repo": repo, "path": path})
        return new

    def leaks_list(self, org_id: str, limit: int = 30, offset: int = 0, status: str = "") -> list[dict]:
        where = "org_id=?" + (" AND status=?" if status in ("new", "confirmed", "dismissed") else "")
        params: list = [org_id] + ([status] if status in ("new", "confirmed", "dismissed") else [])
        return self._all("SELECT * FROM org_leaks WHERE %s ORDER BY id DESC LIMIT ? OFFSET ?" % where,
                         tuple(params) + (int(limit), max(0, int(offset or 0))))

    def leaks_count(self, org_id: str, status: str = "") -> int:
        where = "org_id=?" + (" AND status=?" if status in ("new", "confirmed", "dismissed") else "")
        params: list = [org_id] + ([status] if status in ("new", "confirmed", "dismissed") else [])
        row = self._one("SELECT COUNT(*) AS n FROM org_leaks WHERE %s" % where, tuple(params))
        return int(row["n"]) if row else 0

    def leaks_counts(self, org_id: str) -> dict:
        row = self._one("SELECT SUM(CASE WHEN status='new' THEN 1 ELSE 0 END) AS new_n, SUM(CASE WHEN status='confirmed' THEN 1 ELSE 0 END) AS confirmed_n, SUM(CASE WHEN status='dismissed' THEN 1 ELSE 0 END) AS dismissed_n FROM org_leaks WHERE org_id=?", (org_id,)) or {}
        out = {k: int(row.get(k + "_n") or 0) for k in ("new", "confirmed", "dismissed")}
        out["all"] = sum(out.values())
        return out

    def leak_confirm(self, actor: dict, leak_id: int) -> dict:
        self.require_write(actor)
        org_id = actor["org_id"]
        row = self._one("SELECT * FROM org_leaks WHERE id=? AND org_id=?", (int(leak_id), org_id))
        if not row:
            raise TeamError("Leak hit not found.", 404)
        if row.get("status") != "new":
            raise TeamError("This hit has already been reviewed.")
        url = row.get("url") or ""
        term = (row.get("term") or "").strip().lower()
        dom = term if re.match(r"^[a-z0-9-]+(\.[a-z0-9-]+)+$", term) else ""
        ents = {"domains": [dom] if dom else [], "senders": [term] if "@" in term else []}
        made = self.seccase_open_or_update(org_id, "Public code leak: %s in %s" % (row["term"], row["repo"]),
                                           "high", "leak", ents,
                                           "A public code search found %s in %s %s. Check by hand before you alert staff." % (row["term"], row["repo"], row.get("path") or ""),
                                           {"leak_id": int(leak_id), "url": url}, actor.get("email", ""), "", 0)
        self._write("UPDATE org_leaks SET status='confirmed', case_ref=? WHERE id=? AND org_id=?", (made["ref"], int(leak_id), org_id))
        self._case_event(org_id, made["ref"], "evidence", "leak", "Leak Watch hit confirmed by %s. %s" % (actor.get("email", ""), url),
                         {"leak_id": int(leak_id)}, actor.get("email", ""))
        return {"leak_id": int(leak_id), "case_ref": made["ref"], "created": made.get("created")}

    def leak_dismiss(self, actor: dict, leak_id: int) -> dict:
        self.require_write(actor)
        org_id = actor["org_id"]
        row = self._one("SELECT * FROM org_leaks WHERE id=? AND org_id=?", (int(leak_id), org_id))
        if not row:
            raise TeamError("Leak hit not found.", 404)
        if row.get("status") != "new":
            raise TeamError("This hit has already been reviewed.")
        self._write("UPDATE org_leaks SET status='dismissed' WHERE id=? AND org_id=?", (int(leak_id), org_id))
        return {"leak_id": int(leak_id), "status": "dismissed"}

    def seccase_mark_fp(self, actor: dict, ref: str, note: str = "") -> dict:
        self.require_write(actor)
        org_id = actor["org_id"]
        row = self._case_row(org_id, ref)
        self.seccase_update(actor, ref, status="closed")
        self._case_event(org_id, row["ref"], "false_positive", "user",
                         "Marked as false positive. %s" % ((note or "").strip()[:500]), {}, actor.get("email", ""), "fp")
        return self._case_row(org_id, ref)

    def _parse_ts(self, text: str) -> float:
        try:
            import calendar
            return float(calendar.timegm(time.strptime((text or "")[:19], "%Y-%m-%dT%H:%M:%S")))
        except Exception:
            return 0.0

    def metrics(self, org_id: str) -> dict:
        now_ts = time.time()
        cases = self._all("SELECT * FROM org_cases WHERE org_id=?", (org_id,))
        by_status = {s: 0 for s in CASE_STATUSES}
        by_sev = {s: 0 for s in SEVERITIES}
        by_source: dict = {}
        overdue = unassigned = 0
        close_hours: list[float] = []
        for c in cases:
            st = c.get("status") or "new"
            sv = c.get("severity") or "medium"
            by_status[st] = by_status.get(st, 0) + 1
            by_sev[sv] = by_sev.get(sv, 0) + 1
            by_source[c.get("source") or "manual"] = by_source.get(c.get("source") or "manual", 0) + 1
            if st != "closed":
                if not c.get("owner"):
                    unassigned += 1
                due = self._parse_ts(c.get("due_at") or "")
                if due and due < now_ts:
                    overdue += 1
            elif c.get("closed_at"):
                opened = self._parse_ts(c.get("created_at") or "")
                closed = self._parse_ts(c.get("closed_at") or "")
                if opened and closed >= opened:
                    close_hours.append((closed - opened) / 3600.0)
        fp_row = self._one("SELECT COUNT(DISTINCT ref) AS n FROM org_case_events WHERE org_id=? AND kind='false_positive'", (org_id,))
        fp_n = int(fp_row["n"]) if fp_row else 0
        closed_n = by_status.get("closed", 0)
        alerts_row = self._one("SELECT COUNT(*) AS n, SUM(CASE WHEN delivery!='' THEN 1 ELSE 0 END) AS delivered FROM org_alerts WHERE org_id=?", (org_id,)) or {}
        actions_row = self._one("SELECT COUNT(*) AS n, SUM(CASE WHEN status='pending_approval' THEN 1 ELSE 0 END) AS pending, SUM(CASE WHEN status='done' THEN 1 ELSE 0 END) AS done, SUM(CASE WHEN status='failed' THEN 1 ELSE 0 END) AS failed, SUM(CASE WHEN status='rejected' THEN 1 ELSE 0 END) AS rejected FROM org_actions WHERE org_id=?", (org_id,)) or {}
        digest = self._one("SELECT * FROM org_digests WHERE org_id=? ORDER BY day DESC LIMIT 1", (org_id,)) or {}
        try:
            dsum = json.loads(digest.get("summary") or "{}")
        except Exception:
            dsum = {}
        return {
            "total": len(cases), "open": by_status.get("new", 0) + by_status.get("triaged", 0) + by_status.get("contained", 0),
            "closed": closed_n, "by_status": by_status, "by_severity": by_sev, "by_source": by_source,
            "overdue": overdue, "unassigned": unassigned, "false_positive": fp_n,
            "false_positive_rate": round(100.0 * fp_n / closed_n, 1) if closed_n else 0.0,
            "mean_close_hours": round(sum(close_hours) / len(close_hours), 1) if close_hours else None,
            "alerts_total": int(alerts_row.get("n") or 0), "alerts_delivered": int(alerts_row.get("delivered") or 0),
            "actions_total": int(actions_row.get("n") or 0), "pending_approval": int(actions_row.get("pending") or 0),
            "actions_done": int(actions_row.get("done") or 0), "actions_failed": int(actions_row.get("failed") or 0),
            "actions_rejected": int(actions_row.get("rejected") or 0),
            "leaks_new": self.leaks_count(org_id, "new"), "vulns": self.vulns_counts(org_id),
            "last_digest": {"day": digest.get("day", ""), "created_at": digest.get("created_at", ""),
                            "delivery": digest.get("delivery", ""), **{k: v for k, v in dsum.items() if k not in ("low_medium", "high_critical", "text")}},
        }

    def digest_make(self, org_id: str, day: str | None = None, force: bool = False, only_if_open: bool = False) -> dict | None:
        """Store one daily digest for the org. Returns None when today's digest already exists."""
        day = day or _period()
        if not force and self._one("SELECT id FROM org_digests WHERE org_id=? AND day=?", (org_id, day)):
            return None
        if force and self._one("SELECT id FROM org_digests WHERE org_id=? AND day=?", (org_id, day)):
            self._write("DELETE FROM org_digests WHERE org_id=? AND day=?", (org_id, day))
        counts = self.seccase_counts(org_id)
        if only_if_open and counts["open_n"] == 0:
            return None
        cases = self._all("SELECT * FROM org_cases WHERE org_id=? AND status!='closed' ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, updated_at DESC LIMIT 200", (org_id,))
        low_med = [{"ref": c["ref"], "title": c["title"], "severity": c["severity"], "status": c["status"],
                    "owner": c.get("owner") or ""} for c in cases if c.get("severity") in ("low", "medium")]
        open_high = [{"ref": c["ref"], "title": c["title"], "severity": c["severity"], "owner": c.get("owner") or ""}
                     for c in cases if c.get("severity") in ("high", "critical")]
        summary = {"open": counts["open_n"], "low_medium_open": len(low_med), "high_critical_open": len(open_high),
                   "low_medium": low_med[:40], "high_critical": open_high[:20],
                   "text": "Daily digest %s: %d open cases. %d high or critical. %d low or medium listed." % (day, counts["open_n"], len(open_high), len(low_med))}
        self._write("INSERT INTO org_digests (org_id, day, summary, created_at) VALUES (?,?,?,?)",
                    (org_id, day, json.dumps(summary)[:20000], _now()))
        return summary

    def digest_record_delivery(self, org_id: str, day: str, delivery: str) -> None:
        self._write("UPDATE org_digests SET delivery=? WHERE org_id=? AND day=?", ((delivery or "")[:300], org_id, day))

    def desk_escalate(self, org_id: str, settings: dict | None = None) -> list[dict]:
        """Escalate open High and Critical cases with no owner after the delay."""
        settings = settings or self.desk_settings(org_id)
        org = self.get_org(org_id) or {}
        mins = int(settings.get("escalation_minutes") or 15)
        now_ts = time.time()
        done: list[dict] = []
        rows = self._all("SELECT * FROM org_cases WHERE org_id=? AND status!='closed' AND severity IN ('high','critical') AND (owner='' OR owner IS NULL)", (org_id,))
        for c in rows:
            opened = self._parse_ts(c.get("created_at") or "")
            if not opened or now_ts - opened < mins * 60:
                continue
            if self._one("SELECT id FROM org_case_events WHERE org_id=? AND ref=? AND kind='escalation' AND ext_id='esc'", (org_id, c["ref"])):
                continue
            body = "Case %s (%s) has no owner after %d minutes. Open it and assign someone, or take the first action." % (c["ref"], c["title"], mins)
            self._case_event(org_id, c["ref"], "escalation", "hold",
                             "No owner after %d minutes. Escalated to on-call." % mins, {"to": settings.get("on_call_email", "")}, "hold", "esc")
            self.add_alert(org_id, "", "escalation", c["severity"],
                           ("Unclaimed %s case: %s" % (c["severity"], c["title"]))[:300], body, deliver=True)
            to = settings.get("on_call_email", "")
            if to and to != (org.get("alert_email") or ""):
                try:
                    mailer.send_alert_email({**org, "alert_email": to}, "Unclaimed %s case %s" % (c["severity"], c["ref"]), body)
                except Exception:
                    pass
            done.append({"ref": c["ref"], "severity": c["severity"]})
        return done

    def digest_run(self, org_id: str, day: str | None = None) -> dict:
        """Build and send today's digest for one workspace now."""
        day = day or _period()
        org = self.get_org(org_id) or {}
        settings = self.desk_settings(org_id)
        digest = self.digest_make(org_id, day, force=True) or {}
        delivery = ""
        to = settings.get("on_call_email") or org.get("alert_email") or ""
        if to:
            try:
                res = mailer.send_alert_email({**org, "alert_email": to}, "Hold daily digest %s" % day, digest.get("text", ""))
                delivery = "email sent" if res.get("sent") else "email skipped: %s" % res.get("skipped", "")
            except Exception as exc:
                delivery = "email failed: %s" % str(exc)[:120]
        if org.get("webhook_url"):
            w = self._send_webhook(org["webhook_url"], {"event": "hold.digest", "org_id": org_id, "day": day,
                                                        **{k: v for k, v in digest.items() if k not in ("text", "low_medium", "high_critical")}})
            delivery = (delivery + "; " if delivery else "") + w
        self.digest_record_delivery(org_id, day, delivery)
        return {"day": day, "delivery": delivery or "saved on the metrics page", "summary": digest}

    def desk_tick(self, now_utc_hour: int | None = None, day: str | None = None) -> list[dict]:
        """Run one scheduled pass: escalation and the daily digest for every workspace."""
        if now_utc_hour is None:
            now_utc_hour = time.gmtime().tm_hour
        day = day or _period()
        out: list[dict] = []
        for org in self.list_orgs():
            org_id = org["id"]
            settings = self.desk_settings(org_id)
            esc = self.desk_escalate(org_id, settings)
            digest = None
            if now_utc_hour >= int(settings.get("digest_hour", 8)):
                digest = self.digest_make(org_id, day, only_if_open=True)
                if digest:
                    delivery = ""
                    to = settings.get("on_call_email") or org.get("alert_email") or ""
                    if to:
                        try:
                            res = mailer.send_alert_email({**org, "alert_email": to}, "Hold daily digest %s" % day, digest["text"])
                            delivery = "email sent" if res.get("sent") else "email skipped: %s" % res.get("skipped", "")
                        except Exception as exc:
                            delivery = "email failed: %s" % str(exc)[:120]
                    if org.get("webhook_url"):
                        w = self._send_webhook(org["webhook_url"], {"event": "hold.digest", "org_id": org_id, "day": day,
                                                                    **{k: v for k, v in digest.items() if k not in ("text", "low_medium", "high_critical")}})
                        delivery = (delivery + "; " if delivery else "") + w
                    self.digest_record_delivery(org_id, day, delivery)
            if esc or digest:
                out.append({"org_id": org_id, "escalated": esc, "digest": bool(digest)})
        return out

    # ------------------------------------------------------------------ plans
    def request_upgrade(self, actor: dict, plan: str, note: str = "") -> int:
        self._require_manage(actor)
        if plan not in ("team", "bank"):
            raise TeamError("Choose the Team or Bank plan.")
        return self._insert(
            "INSERT INTO org_upgrade_requests (org_id, plan, note, created_at, status) VALUES (?,?,?,?,?)",
            (actor["org_id"], plan, (note or "").strip()[:1000], _now(), "new"),
        )

    def upgrade_requests(self, org_id: str | None = None) -> list[dict]:
        if org_id:
            return self._all("SELECT * FROM org_upgrade_requests WHERE org_id=? ORDER BY id DESC", (org_id,))
        return self._all("SELECT * FROM org_upgrade_requests ORDER BY id DESC LIMIT 100")

    def list_orgs(self) -> list[dict]:
        return self._all("SELECT * FROM orgs ORDER BY created_at DESC")

    def set_plan(self, org_id: str, plan: str) -> None:
        if plan not in PLANS:
            raise TeamError("Unknown plan.")
        if not self.get_org(org_id):
            raise TeamError("Workspace not found.", 404)
        self._write("UPDATE orgs SET plan=? WHERE id=?", (plan, org_id))

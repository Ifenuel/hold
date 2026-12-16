"""Patient records vault: encrypted charts, role sign-in, hash-chained audit log, versions, backups."""
from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import sqlite3
import time
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import config

ROLES = ("admin", "doctor", "nurse", "reception")
PERMS = {
    "admin": {"register", "view", "view_clinical", "edit", "history", "audit", "backup", "export", "users"},
    "doctor": {"register", "view", "view_clinical", "edit", "history", "export"},
    "nurse": {"register", "view", "view_clinical", "edit", "history"},
    "reception": {"register", "view"},
}
VITALS = ("height_cm", "weight_kg", "bp", "pulse", "temp_c", "spo2", "resp_rate")
CLINICAL = ("blood_group", "allergies", "conditions", "medications", "notes")
ENTRY_KEYS = ("visits", "results", "appointments")
ENTRY_FIELDS = {
    "visit": ("date", "complaint", "vitals", "exam", "diagnosis", "plan", "doctor"),
    "result": ("date", "test", "result", "unit", "lab"),
    "appointment": ("date", "time", "reason", "status"),
}
DEMOGRAPHIC = ("full_name", "sex", "dob", "phone", "address", "next_of_kin")
CHART_FIELDS = DEMOGRAPHIC + VITALS + CLINICAL

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    role TEXT NOT NULL,
    salt BLOB NOT NULL,
    pw_hash BLOB NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS patients (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    code TEXT UNIQUE NOT NULL,
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    patient_code TEXT NOT NULL,
    version INTEGER NOT NULL,
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    sha256 TEXT NOT NULL,
    author TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    UNIQUE(patient_code, version)
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    subject TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    actor_name TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT '',
    chain_version INTEGER NOT NULL DEFAULT 1,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS backups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL
);
"""


PG_SCHEMA = """
CREATE SCHEMA IF NOT EXISTS hold_vault;
CREATE TABLE IF NOT EXISTS hold_vault.users (
    id SERIAL PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    role TEXT NOT NULL,
    salt BYTEA NOT NULL,
    pw_hash BYTEA NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hold_vault.patients (
    id SERIAL PRIMARY KEY,
    code TEXT UNIQUE NOT NULL,
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hold_vault.versions (
    id SERIAL PRIMARY KEY,
    patient_code TEXT NOT NULL,
    version INTEGER NOT NULL,
    nonce BYTEA NOT NULL,
    ciphertext BYTEA NOT NULL,
    sha256 TEXT NOT NULL,
    author TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    UNIQUE(patient_code, version)
);
CREATE TABLE IF NOT EXISTS hold_vault.audit (
    id SERIAL PRIMARY KEY,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    subject TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    actor_name TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT '',
    chain_version INTEGER NOT NULL DEFAULT 1,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);
ALTER TABLE {schema}.audit ADD COLUMN IF NOT EXISTS actor_name TEXT NOT NULL DEFAULT '';
ALTER TABLE {schema}.audit ADD COLUMN IF NOT EXISTS ip TEXT NOT NULL DEFAULT '';
ALTER TABLE {schema}.audit ADD COLUMN IF NOT EXISTS chain_version INTEGER NOT NULL DEFAULT 1;
CREATE TABLE IF NOT EXISTS hold_vault.backups (
    id SERIAL PRIMARY KEY,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL
);
"""


class _PgCursor:
    def __init__(self, cur):
        self.cur = cur

    def fetchone(self):
        return self.cur.fetchone()

    def fetchall(self):
        return self.cur.fetchall()


class PgConn:
    """Small wrapper so the same SQL runs on Postgres (schema hold_vault)."""

    def __init__(self, dsn: str):
        import psycopg2
        from psycopg2.extras import RealDictCursor

        self.dsn = dsn
        self.con = psycopg2.connect(dsn, connect_timeout=10, cursor_factory=RealDictCursor)

    def execute(self, sql: str, params=()):
        sql = re.sub(r"\b(FROM|INTO|UPDATE|JOIN)\s+(users|patients|versions|audit|backups)\b", r"\1 hold_vault.\2", sql)
        cur = self.con.cursor()
        cur.execute(sql.replace("?", "%s"), params)
        return _PgCursor(cur)

    def executescript(self, script: str):
        cur = self.con.cursor()
        cur.execute(script.format(schema="hold_vault"))

    def commit(self):
        self.con.commit()

    def rollback(self):
        self.con.rollback()

    def close(self):
        self.con.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        if exc_type:
            self.con.rollback()
        else:
            self.con.commit()
        self.con.close()


class VaultError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_key(data_dir: Path, key: bytes | None = None) -> bytes:
    """Key from HOLD_VAULT_KEY (base64, 32 bytes) or data_dir/vault.key, created on first run."""
    if key is not None:
        return key
    env = os.environ.get("HOLD_VAULT_KEY", "").strip()
    if env:
        raw = base64.b64decode(env)
        if len(raw) != 32:
            raise VaultError("HOLD_VAULT_KEY must be 32 bytes in base64.")
        return raw
    path = Path(data_dir) / "vault.key"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = secrets.token_bytes(32)
        path.write_bytes(base64.b64encode(raw))
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return raw
    return base64.b64decode(path.read_bytes())


def _hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)


class Vault:
    def __init__(self, data_dir: str | Path, key: bytes | None = None):
        self.data_dir = Path(data_dir) if data_dir else config.DATA_DIR
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data_dir / "vault.db"
        self.db_url = os.environ.get("HOLD_VAULT_DB_URL", "").strip()
        self._pg_schema = "hold_vault"
        self.key = load_key(self.data_dir, key)
        if self.db_url:
            model = PG_SCHEMA.replace("hold_vault", "{schema}")
            with self.connect() as con:
                con.executescript(model)
        else:
            with self.connect() as con:
                con.executescript(SCHEMA)
                have = {r["name"] for r in con.execute("PRAGMA table_info(audit)").fetchall()}
                for col, ddl in (("actor_name", "TEXT NOT NULL DEFAULT ''"),
                                 ("ip", "TEXT NOT NULL DEFAULT ''"),
                                 ("chain_version", "INTEGER NOT NULL DEFAULT 1")):
                    if col not in have:
                        con.execute("ALTER TABLE audit ADD COLUMN %s %s" % (col, ddl))

    def connect(self):
        if self.db_url:
            return PgConn(self.db_url)
        con = sqlite3.connect(str(self.db_path), timeout=10)
        con.row_factory = sqlite3.Row
        return con

    # --- users ---
    def create_user(self, email: str, name: str, role: str, password: str, actor: str | None = None,
                    actor_name: str = "", ip: str = "") -> dict:
        email = email.strip().lower()
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
            raise VaultError("Type a valid email address.")
        if role not in ROLES:
            raise VaultError("Role must be admin, doctor, nurse or reception.")
        if len(password) < 10:
            raise VaultError("Use a password with at least 10 characters.")
        salt = secrets.token_bytes(16)
        con = self.connect()
        try:
            con.execute("INSERT INTO users (email, name, role, salt, pw_hash, created_at) VALUES (?,?,?,?,?,?)",
                        (email, name.strip() or email, role, salt, _hash_password(password, salt), _now()))
            con.commit()
        except Exception as exc:
            if exc.__class__.__name__ in ("IntegrityError", "UniqueViolation"):
                raise VaultError("That email already has an account.")
            raise
        finally:
            con.close()
        self.append_audit(actor or "system", "user_created", email, "role=" + role, actor_name=actor_name, ip=ip)
        return {"email": email, "name": name.strip() or email, "role": role}

    def auth(self, email: str, password: str, ip: str = "") -> dict | None:
        con = self.connect()
        row = con.execute("SELECT * FROM users WHERE email=?", (email.strip().lower(),)).fetchone()
        con.close()
        if not row:
            return None
        if not hmac.compare_digest(_hash_password(password, bytes(row["salt"])), bytes(row["pw_hash"])):
            return None
        self.append_audit(row["email"], "sign_in", row["email"], "", actor_name=row["name"], ip=ip)
        return {"id": row["id"], "email": row["email"], "name": row["name"], "role": row["role"]}

    def users(self) -> list[dict]:
        con = self.connect()
        rows = con.execute("SELECT email, name, role, created_at FROM users ORDER BY email").fetchall()
        con.close()
        return [dict(r) for r in rows]

    def user_id_for(self, email: str) -> int | None:
        con = self.connect()
        row = con.execute("SELECT id FROM users WHERE email=?", ((email or "").strip().lower(),)).fetchone()
        con.close()
        return int(row["id"]) if row else None

    def user_by_id(self, user_id: int) -> dict | None:
        con = self.connect()
        row = con.execute("SELECT id, email, name, role FROM users WHERE id=?", (user_id,)).fetchone()
        con.close()
        return dict(row) if row else None

    def _allowed(self, actor: dict, perm: str) -> bool:
        if perm not in PERMS.get(actor.get("role", ""), set()):
            raise VaultError("Your role cannot do that.", 403)

    # --- patients ---
    def _next_code(self, con: sqlite3.Connection) -> str:
        row = con.execute("SELECT COUNT(*) AS n FROM patients").fetchone()
        return "P-%05d" % (int(row["n"]) + 1)

    def register_patient(self, actor: dict, chart: dict, note: str = "", ip: str = "") -> str:
        self._allowed(actor, "register")
        clean = self._clean_chart(chart)
        if not clean["full_name"]:
            raise VaultError("Full name is needed.")
        con = self.connect()
        code = self._next_code(con)
        con.execute("INSERT INTO patients (code, created_at, created_by) VALUES (?,?,?)", (code, _now(), actor["email"]))
        con.commit()
        con.close()
        self.append_audit(actor["email"], "patient_registered", code, "name recorded encrypted",
                          actor_name=actor.get("name", ""), ip=ip)
        self._store_version(actor, code, clean, 1, note or "first version", ip=ip)
        return code

    def _store_version(self, actor: dict, code: str, chart: dict, version: int, note: str, ip: str = "") -> None:
        plain = json.dumps(chart, sort_keys=True, separators=(",", ":")).encode("utf-8")
        nonce = secrets.token_bytes(12)
        blob = AESGCM(self.key).encrypt(nonce, plain, code.encode("utf-8"))
        con = self.connect()
        con.execute(
            "INSERT INTO versions (patient_code, version, nonce, ciphertext, sha256, author, note, created_at) VALUES (?,?,?,?,?,?,?,?)",
            (code, version, nonce, blob, _sha(blob), actor["email"], note[:300], _now()),
        )
        con.commit()
        con.close()
        self.append_audit(actor["email"], "chart_saved", code, "version=%d sha256=%s" % (version, _sha(blob)),
                          actor_name=actor.get("name", ""), ip=ip)

    def _clean_chart(self, chart: dict, existing: dict | None = None) -> dict:
        clean = {k: str((chart or {}).get(k, "") or "").strip()[:2000] for k in CHART_FIELDS}
        for key in ENTRY_KEYS:
            val = (chart or {}).get(key)
            if not isinstance(val, list):
                val = (existing or {}).get(key, []) if existing else []
            clean[key] = val
        return clean

    def _latest(self, code: str) -> tuple[sqlite3.Row | None, dict]:
        con = self.connect()
        row = con.execute("SELECT * FROM versions WHERE patient_code=? ORDER BY version DESC LIMIT 1", (code,)).fetchone()
        con.close()
        if not row:
            return None, {}
        return row, self._decrypt(code, row)

    def add_version(self, actor: dict, code: str, chart: dict, note: str = "", ip: str = "") -> int:
        self._allowed(actor, "edit")
        row, existing = self._latest(code)
        if not row:
            raise VaultError("Patient not found.", 404)
        clean = self._clean_chart(chart, existing)
        if not clean["full_name"]:
            raise VaultError("Full name is needed.")
        version = int(row["version"]) + 1
        self._store_version(actor, code, clean, version, note or "updated", ip=ip)
        return version

    def add_clinical(self, actor: dict, code: str, kind: str, data: dict, note: str = "", ip: str = "") -> int:
        if kind not in ENTRY_FIELDS:
            raise VaultError("Unknown record type.", 400)
        if kind == "appointment":
            if actor.get("role") not in ROLES:
                raise VaultError("Your role cannot do that.", 403)
        else:
            self._allowed(actor, "edit")
        row, existing = self._latest(code)
        if not row:
            raise VaultError("Patient not found.", 404)
        entry = {}
        for k in ENTRY_FIELDS[kind]:
            entry[k] = str((data or {}).get(k, "") or "").strip()[:4000]
        if kind == "visit":
            if not (entry["complaint"] or entry["diagnosis"] or entry["plan"]):
                raise VaultError("Add the complaint, diagnosis or plan for this visit.")
            if not entry["date"]:
                entry["date"] = _now()[:10]
            if not entry["doctor"]:
                entry["doctor"] = actor.get("name", "")
            self._check_date(entry["date"])
        elif kind == "result":
            if not entry["test"] or not entry["result"]:
                raise VaultError("Test name and result are needed.")
            if not entry["date"]:
                entry["date"] = _now()[:10]
            self._check_date(entry["date"])
        else:
            if not entry["date"] or not entry["reason"]:
                raise VaultError("Appointment date and reason are needed.")
            self._check_date(entry["date"])
            if not entry["status"]:
                entry["status"] = "scheduled"
            if not entry["time"]:
                entry["time"] = ""
            entry["booked_by"] = actor.get("name", "")
        entry["id"] = secrets.token_hex(4)
        entry["created_at"] = _now()
        entry["author"] = actor["email"]
        chart = self._clean_chart(existing, existing)
        chart.setdefault(kind + "s", [])
        chart[kind + "s"].append(entry)
        version = int(row["version"]) + 1
        self._store_version(actor, code, chart, version, note or ("%s added" % kind), ip=ip)
        self.append_audit(actor["email"], "clinical_added", code, "%s id=%s version=%d" % (kind, entry["id"], version),
                          actor_name=actor.get("name", ""), ip=ip)
        return version

    @staticmethod
    def _check_date(value: str) -> None:
        if not re.match(r"^\d{4}-\d{2}-\d{2}$", value or ""):
            raise VaultError("Use a date in YYYY-MM-DD format.", 422)
        try:
            datetime.date.fromisoformat(value)
        except ValueError:
            raise VaultError("Use a real calendar date in YYYY-MM-DD format.", 422)

    def _decrypt(self, code: str, row: sqlite3.Row) -> dict:
        if _sha(bytes(row["ciphertext"])) != row["sha256"]:
            raise VaultError("This record version failed its hash check.", 409)
        try:
            plain = AESGCM(self.key).decrypt(bytes(row["nonce"]), bytes(row["ciphertext"]), code.encode("utf-8"))
        except Exception:
            raise VaultError("This record version could not be decrypted.", 409)
        return json.loads(plain.decode("utf-8"))

    def list_patients(self, actor: dict) -> list[dict]:
        self._allowed(actor, "view")
        con = self.connect()
        rows = con.execute(
            "SELECT p.code, p.created_at, MAX(v.version) AS version, MAX(v.created_at) AS updated_at "
            "FROM patients p LEFT JOIN versions v ON v.patient_code = p.code GROUP BY p.code, p.created_at ORDER BY p.code"
        ).fetchall()
        con.close()
        out = [dict(r) for r in rows]
        for d in out:
            d["name"] = ""
            d["sex"] = ""
            d["dob"] = ""
            con2 = self.connect()
            v = con2.execute("SELECT * FROM versions WHERE patient_code=? ORDER BY version DESC LIMIT 1", (d["code"],)).fetchone()
            con2.close()
            if v:
                try:
                    ch = self._decrypt(d["code"], v)
                    d["name"] = ch.get("full_name", "")
                    d["sex"] = ch.get("sex", "")
                    d["dob"] = ch.get("dob", "")
                except VaultError:
                    pass
        return out

    def get_patient(self, actor: dict, code: str, ip: str = "") -> dict:
        self._allowed(actor, "view")
        con = self.connect()
        row = con.execute("SELECT * FROM versions WHERE patient_code=? ORDER BY version DESC LIMIT 1", (code,)).fetchone()
        con.close()
        if not row:
            raise VaultError("Patient not found.", 404)
        chart = self._decrypt(code, row)
        self.append_audit(actor["email"], "chart_viewed", code, "version=%d" % row["version"],
                          actor_name=actor.get("name", ""), ip=ip)
        if "view_clinical" not in PERMS[actor["role"]]:
            appts = chart.get("appointments", [])
            chart = {k: chart.get(k, "") for k in DEMOGRAPHIC}
            chart["appointments"] = appts
        return {"code": code, "version": row["version"], "updated_at": row["created_at"], "chart": chart,
                "author": row["author"], "sha256": row["sha256"]}

    def history(self, actor: dict, code: str, ip: str = "") -> list[dict]:
        self._allowed(actor, "history")
        con = self.connect()
        rows = con.execute("SELECT * FROM versions WHERE patient_code=? ORDER BY version DESC", (code,)).fetchall()
        con.close()
        out = []
        for r in rows:
            out.append({"version": r["version"], "author": r["author"], "created_at": r["created_at"],
                        "note": r["note"], "sha256": r["sha256"], "chart": self._decrypt(code, r)})
        self.append_audit(actor["email"], "history_viewed", code, "versions=%d" % len(out),
                          actor_name=actor.get("name", ""), ip=ip)
        return out

    # --- audit ---
    @staticmethod
    def _audit_body(prev: str, ts: str, actor: str, action: str, subject: str, detail: str,
                    actor_name: str = "", ip: str = "", version: int = 1) -> str:
        if int(version or 1) >= 2:
            return "|".join([prev, ts, actor, actor_name, ip, action, subject, detail])
        return "|".join([prev, ts, actor, action, subject, detail])

    def append_audit(self, actor: str, action: str, subject: str = "", detail: str = "",
                     actor_name: str = "", ip: str = "") -> None:
        con = self.connect()
        last = con.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        prev = last["hash"] if last else "0" * 64
        ts = _now()
        actor_name = (actor_name or "").strip()[:120]
        ip = (ip or "").strip()[:64]
        digest = _sha(self._audit_body(prev, ts, actor, action, subject, detail, actor_name, ip, 2).encode("utf-8"))
        con.execute("INSERT INTO audit (ts, actor, action, subject, detail, actor_name, ip, chain_version, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (ts, actor, action, subject, detail, actor_name, ip, 2, prev, digest))
        con.commit()
        con.close()

    def audit_log(self, actor: dict, limit: int = 20, offset: int = 0) -> dict:
        self._allowed(actor, "audit")
        limit = max(1, min(int(limit), 1000))
        offset = max(0, int(offset))
        con = self.connect()
        total_row = con.execute("SELECT COUNT(*) AS n FROM audit").fetchone()
        total = int(total_row["n"])
        rows = con.execute("SELECT * FROM audit ORDER BY id DESC LIMIT ? OFFSET ?", (limit, offset)).fetchall()
        con.close()
        return {"entries": [dict(r) for r in rows], "chain": self.verify_audit(), "total": total,
                "limit": limit, "offset": offset}

    def verify_audit(self) -> dict:
        con = self.connect()
        rows = con.execute("SELECT * FROM audit ORDER BY id ASC").fetchall()
        con.close()
        prev = "0" * 64
        for r in rows:
            d = dict(r)
            body = self._audit_body(prev, d["ts"], d["actor"], d["action"], d["subject"], d["detail"],
                                    d.get("actor_name") or "", d.get("ip") or "", d.get("chain_version") or 1)
            if d["prev_hash"] != prev or _sha(body.encode("utf-8")) != d["hash"]:
                return {"ok": False, "entries": len(rows), "broken_at": d["id"]}
            prev = d["hash"]
        return {"ok": True, "entries": len(rows), "last_hash": prev}

    # --- backup and restore ---
    def backup(self, actor: dict, copy_dir: str | None = None, ip: str = "") -> dict:
        self._allowed(actor, "backup")
        if self.db_url:
            return self._backup_shared(actor, ip=ip)
        out_dir = self.data_dir / "backups"
        out_dir.mkdir(parents=True, exist_ok=True)
        tmp = out_dir / "vault-snapshot.db"
        src = sqlite3.connect(str(self.db_path))
        dst = sqlite3.connect(str(tmp))
        src.backup(dst)
        dst.close()
        src.close()
        nonce = secrets.token_bytes(12)
        blob = AESGCM(self.key).encrypt(nonce, tmp.read_bytes(), b"hold-vault-backup")
        tmp.unlink()
        path = out_dir / ("vault-%s.holdbak" % time.strftime("%Y%m%d-%H%M%S"))
        path.write_bytes(nonce + blob)
        digest = _sha(path.read_bytes())
        copied = ""
        if copy_dir:
            off = Path(copy_dir)
            off.mkdir(parents=True, exist_ok=True)
            target = off / path.name
            target.write_bytes(path.read_bytes())
            if _sha(target.read_bytes()) != digest:
                raise VaultError("The off-machine copy did not match. Check that drive.", 500)
            copied = str(target)
        con = self.connect()
        con.execute("INSERT INTO backups (path, sha256, created_at, created_by) VALUES (?,?,?,?)",
                    (path.name, digest, _now(), actor["email"]))
        con.commit()
        con.close()
        self.append_audit(actor["email"], "backup_created", path.name, "sha256=" + digest,
                          actor_name=actor.get("name", ""), ip=ip)
        return {"file": path.name, "sha256": digest, "bytes": path.stat().st_size, "copied_to": copied}

    def _backup_shared(self, actor: dict, ip: str = "") -> dict:
        """Encrypted JSON snapshot of every vault table, returned as a download."""
        con = self.connect()
        dump = {"format": "hold-vault-backup-v1", "created_at": _now(),
                "created_by": actor["email"], "tables": {}}
        for table in ("users", "patients", "versions", "audit", "backups"):
            rows = con.execute("SELECT * FROM %s ORDER BY id ASC" % table).fetchall()
            items = []
            for r in rows:
                d = dict(r)
                for k, v in list(d.items()):
                    if isinstance(v, (bytes, bytearray, memoryview)):
                        d[k] = {"__b64__": base64.b64encode(bytes(v)).decode("ascii")}
                items.append(d)
            dump["tables"][table] = items
        con.close()
        plain = json.dumps(dump, sort_keys=True, separators=(",", ":")).encode("utf-8")
        nonce = secrets.token_bytes(12)
        blob = nonce + AESGCM(self.key).encrypt(nonce, plain, b"hold-vault-backup")
        digest = _sha(blob)
        name = "vault-%s.holdbak" % time.strftime("%Y%m%d-%H%M%S")
        con = self.connect()
        con.execute("INSERT INTO backups (path, sha256, created_at, created_by) VALUES (?,?,?,?)",
                    (name, digest, _now(), actor["email"]))
        con.commit()
        con.close()
        self.append_audit(actor["email"], "backup_created", name, "sha256=" + digest,
                          actor_name=actor.get("name", ""), ip=ip)
        return {"file": name, "sha256": digest, "bytes": len(blob), "copied_to": "", "blob": blob}

    @staticmethod
    def _unpack_value(v):
        if isinstance(v, dict) and "__b64__" in v:
            return base64.b64decode(v["__b64__"])
        return v

    def _open_shared_backup(self, blob: bytes) -> dict:
        if not blob or len(blob) < 20 or len(blob) > 50_000_000:
            raise VaultError("That backup file is empty or too large.", 400)
        try:
            plain = AESGCM(self.key).decrypt(bytes(blob[:12]), bytes(blob[12:]), b"hold-vault-backup")
            dump = json.loads(plain.decode("utf-8"))
        except Exception:
            raise VaultError("This file cannot be opened with the vault key. Choose a Hold vault backup file.", 400)
        if not isinstance(dump, dict) or dump.get("format") != "hold-vault-backup-v1" or not isinstance(dump.get("tables"), dict):
            raise VaultError("This is not a Hold vault backup file.", 400)
        tables = dump["tables"]
        for t in ("users", "patients", "versions", "audit", "backups"):
            if not isinstance(tables.get(t), list):
                raise VaultError("The backup file is incomplete.", 400)
        return dump

    def restore_shared(self, actor: dict, blob: bytes, ip: str = "") -> dict:
        self._allowed(actor, "backup")
        dump = self._open_shared_backup(blob)
        tables = dump["tables"]
        specs = {
            "users": ("email", "name", "role", "salt", "pw_hash", "created_at"),
            "patients": ("code", "created_at", "created_by"),
            "versions": ("patient_code", "version", "nonce", "ciphertext", "sha256", "author", "note", "created_at"),
            "audit": ("ts", "actor", "action", "subject", "detail", "actor_name", "ip", "chain_version", "prev_hash", "hash"),
            "backups": ("path", "sha256", "created_at", "created_by"),
        }
        con = self.connect()
        try:
            for t in ("audit", "versions", "patients", "backups", "users"):
                con.execute("DELETE FROM %s" % t)
            for t in ("users", "patients", "versions", "audit", "backups"):
                cols = specs[t]
                ph = ",".join("?" for _ in cols)
                for row in tables[t]:
                    con.execute("INSERT INTO %s (%s) VALUES (%s)" % (t, ",".join(cols), ph),
                                [self._unpack_value(row.get(c)) for c in cols])
            con.commit()
        except Exception:
            con.rollback()
            con.close()
            raise
        con.close()
        if self.db_url:
            try:
                con = self.connect()
                for t in ("users", "patients", "versions", "audit", "backups"):
                    con.execute("SELECT setval(pg_get_serial_sequence('%s.%s','id'), COALESCE((SELECT MAX(id) FROM %s), 0) + 1, false)" % (self._pg_schema, t, t))
                con.commit()
                con.close()
            except Exception:
                pass
        if not self.verify_audit()["ok"]:
            raise VaultError("The restored log did not pass its chain check. Ask for the previous backup.", 409)
        self.append_audit(actor["email"], "backup_restored", dump.get("created_at", ""), "patients=%d" % len(tables["patients"]),
                          actor_name=actor.get("name", ""), ip=ip)
        return {"patients": len(tables["patients"]), "users": len(tables["users"])}

    def restore(self, actor: dict, backup_file: str, ip: str = "") -> dict:
        self._allowed(actor, "backup")
        if self.db_url:
            raise VaultError("Upload the backup file on the audit page to restore it.", 400)
        path = self.data_dir / "backups" / Path(backup_file).name
        if not path.exists():
            raise VaultError("Backup file not found.", 404)
        raw = path.read_bytes()
        con = self.connect()
        row = con.execute("SELECT sha256 FROM backups WHERE path=?", (path.name,)).fetchone()
        con.close()
        if not row or row["sha256"] != _sha(raw):
            raise VaultError("Backup hash does not match. Restore stopped.", 409)
        plain = AESGCM(self.key).decrypt(raw[:12], raw[12:], b"hold-vault-backup")
        target = self.data_dir / "restored" / ("vault-%s.db" % time.strftime("%Y%m%d-%H%M%S"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(plain)
        chk = sqlite3.connect(str(target))
        patients = chk.execute("SELECT COUNT(*) FROM patients").fetchone()[0]
        chk.close()
        self.append_audit(actor["email"], "backup_restored", path.name, "patients=%d" % patients,
                          actor_name=actor.get("name", ""), ip=ip)
        return {"restored_to": str(target), "patients": patients}

    def backups(self) -> list[dict]:
        con = self.connect()
        rows = con.execute("SELECT path, sha256, created_at, created_by FROM backups ORDER BY id DESC").fetchall()
        con.close()
        return [dict(r) for r in rows]

    # --- export ---
    def export_case(self, actor: dict, code: str, ip: str = "") -> dict:
        self._allowed(actor, "export")
        con = self.connect()
        rows = con.execute("SELECT * FROM versions WHERE patient_code=? ORDER BY version ASC", (code,)).fetchall()
        audits = con.execute("SELECT * FROM audit WHERE subject=? ORDER BY id ASC", (code,)).fetchall()
        con.close()
        if not rows:
            raise VaultError("Patient not found.", 404)
        versions = [{"version": r["version"], "author": r["author"], "created_at": r["created_at"],
                     "sha256": r["sha256"], "note": r["note"], "chart": self._decrypt(code, r)} for r in rows]
        self.append_audit(actor["email"], "case_exported", code, "versions=%d" % len(rows),
                          actor_name=actor.get("name", ""), ip=ip)
        return {"patient_code": code, "exported_at": _now(), "exported_by": actor["email"],
                "versions": versions, "audit": [dict(a) for a in audits], "audit_chain": self.verify_audit()}

    def export_pdf(self, actor: dict, code: str, path: str, ip: str = "") -> dict:
        from .vault_pdf import build_export_pdf

        data = self.export_case(actor, code, ip=ip)
        build_export_pdf(data, path)
        return {"file": path}

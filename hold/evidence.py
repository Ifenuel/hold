"""Proof that the evidence was not changed. A SHA-256 for the raw email and a hash-chained log."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _canonical(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def entry_hash(entry: dict) -> str:
    return hashlib.sha256(_canonical(entry).encode("utf-8")).hexdigest()


class CustodyLog:
    """Append-only JSON lines. Each entry carries the hash of the entry before it."""

    def __init__(self, path: Path):
        self.path = Path(path)

    def read(self) -> list[dict]:
        if not self.path.exists():
            return []
        out = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                out.append(json.loads(line))
        return out

    def append(self, case_id: str, action: str, detail: str, actor: str = "hold") -> dict:
        entries = self.read()
        prev = entries[-1]["hash"] if entries else GENESIS
        entry = {
            "seq": len(entries) + 1,
            "time": now_iso(),
            "case": case_id,
            "action": action,
            "detail": detail,
            "actor": actor,
            "prev": prev,
        }
        entry["hash"] = entry_hash(entry)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry

    def verify(self) -> dict:
        return verify_entries(self.read())


def verify_entries(entries: list[dict]) -> dict:
    prev = GENESIS
    for i, e in enumerate(entries, 1):
        if e.get("seq") != i:
            return {"ok": False, "at": i, "reason": "sequence gap"}
        if e.get("prev") != prev:
            return {"ok": False, "at": i, "reason": "chain link does not match"}
        if e.get("hash") != entry_hash(e):
            return {"ok": False, "at": i, "reason": "entry was edited"}
        prev = e["hash"]
    return {"ok": True, "entries": len(entries), "head": prev}

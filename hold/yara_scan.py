"""YARA-X scanner for Hold attachments and uploaded files.

YARA-X is VirusTotal's faster YARA engine. Hold reads files as bytes only and
never opens or runs them. The rule pack is in hold/rules/yara.
"""
from __future__ import annotations

import io
import zipfile
from pathlib import Path

RULES_DIR = Path(__file__).with_name("rules") / "yara"
MAX_ZIP_MEMBER = 8 * 1024 * 1024
MAX_ZIP_TOTAL = 25 * 1024 * 1024
MAX_ZIP_ENTRIES = 100

_ENGINE: dict | None = None


def reload_engine() -> dict:
    global _ENGINE
    _ENGINE = None
    return engine_info()


def engine_info() -> dict:
    global _ENGINE
    if _ENGINE is not None:
        return _ENGINE
    info = {"available": False, "version": "", "rules": [], "error": "", "engine": None, "compiled": None}
    try:
        import yara_x
        from importlib.metadata import version
        info["version"] = version("yara-x")
    except Exception as exc:
        info["error"] = "YARA-X Python package is not installed." if isinstance(exc, ImportError) else str(exc)[:200]
        _ENGINE = info
        return info
    try:
        sources = []
        if RULES_DIR.is_dir():
            for p in sorted(RULES_DIR.glob("*.yar")) + sorted(RULES_DIR.glob("*.yara")):
                sources.append(p.read_text(encoding="utf-8"))
        if not sources:
            info["error"] = "No YARA-X rule files found."
            _ENGINE = info
            return info
        compiled = yara_x.compile("\n".join(sources))
        rules = []
        for rule in compiled:
            meta = dict(rule.metadata)
            rules.append({
                "id": rule.identifier,
                "description": meta.get("description", ""),
                "severity": meta.get("severity", "high"),
                "tags": list(rule.tags),
                "reference": meta.get("reference", ""),
            })
        info.update({"available": True, "rules": rules, "compiled": compiled, "engine": "yara-x"})
    except Exception as exc:
        info["error"] = "YARA-X rule compile failed: %s" % str(exc)[:240]
    _ENGINE = info
    return info


def _match_to_finding(match, name: str) -> dict:
    meta = dict(match.metadata)
    description = meta.get("description", "") or "Matched a built-in Hold rule."
    severity = "medium" if meta.get("severity") == "medium" else "high"
    return {
        "severity": severity,
        "code": "yara_x_match",
        "title": "YARA-X matched %s" % match.identifier,
        "detail": "%s: %s (YARA-X rule %s)." % (name, description, match.identifier),
        "advice": "Do not open it. Keep the email as evidence and report it.",
        "engine": "yara-x",
        "rule": match.identifier,
    }


def scan_bytes(data: bytes, name: str = "attachment") -> list[dict]:
    """Scan raw bytes with YARA-X and return Hold findings."""
    eng = engine_info()
    if not eng.get("available") or not data:
        return []
    try:
        import yara_x
        scanner = yara_x.Scanner(eng["compiled"])
        scanner.set_timeout(5)
        results = scanner.scan(data)
        return [_match_to_finding(m, name) for m in results.matching_rules]
    except Exception:
        return []


def scan_zip_members(data: bytes, name: str = "attachment") -> list[dict]:
    """Scan files inside a zip or Office package without extracting them to disk."""
    eng = engine_info()
    if not eng.get("available") or not data:
        return []
    try:
        if not zipfile.is_zipfile(io.BytesIO(data)):
            return []
    except Exception:
        return []
    out: list[dict] = []
    seen: set[str] = set()
    total = 0
    entries = 0
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for info in z.infolist():
                if info.is_dir() or entries >= MAX_ZIP_ENTRIES:
                    continue
                if info.file_size > MAX_ZIP_MEMBER:
                    continue
                try:
                    with z.open(info) as fh:
                        raw = fh.read(MAX_ZIP_MEMBER + 1)
                except Exception:
                    continue
                if len(raw) > MAX_ZIP_MEMBER:
                    continue
                total += len(raw)
                entries += 1
                if total > MAX_ZIP_TOTAL:
                    break
                label = "%s: %s" % (name, info.filename)
                for f in scan_bytes(raw, label):
                    key = f.get("rule", "") + "|" + label
                    if key in seen:
                        continue
                    seen.add(key)
                    out.append(f)
    except Exception:
        return out
    return out

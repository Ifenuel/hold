"""Sigma detection engine for Hold workspace events.

Rules use the open Sigma rule format and are validated with pySigma at load
time. Hold evaluates the standard field modifiers used by its own rule pack
against audit events from the workspace: logins, member changes, suppliers,
watches, alert handling, settings and case exports.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import json
import re
from pathlib import Path

RULES_DIR = Path(__file__).with_name("rules") / "sigma"
_MISSING = object()
_RULES: dict | None = None


def reload_rules() -> dict:
    global _RULES
    _RULES = None
    return load_rules()


def load_rules() -> dict:
    global _RULES
    if _RULES is not None:
        return _RULES
    import yaml

    sigma_version = ""
    validator = None
    try:
        from importlib.metadata import version
        sigma_version = version("pySigma")
        from sigma.rule import SigmaRule
        validator = SigmaRule
    except Exception:
        pass
    rules: list[dict] = []
    errors: list[dict] = []
    paths: list[Path] = []
    if RULES_DIR.is_dir():
        paths = sorted(RULES_DIR.glob("*.yml")) + sorted(RULES_DIR.glob("*.yaml"))
    for p in paths:
        try:
            text = p.read_text(encoding="utf-8")
            if validator is not None:
                validator.from_yaml(text)
            doc = yaml.safe_load(text)
            if not isinstance(doc, dict) or "detection" not in doc:
                raise ValueError("Rule has no detection block.")
            cond = str(doc["detection"].get("condition", "")).strip()
            det = {k: v for k, v in doc["detection"].items() if k != "condition"}
            if not cond or not det:
                raise ValueError("Rule has no condition or detections.")
            rules.append({
                "file": p.name,
                "id": str(doc.get("id", "")),
                "title": str(doc.get("title", p.stem)),
                "description": str(doc.get("description", "")),
                "level": str(doc.get("level", "medium")).lower(),
                "status": str(doc.get("status", "")),
                "author": str(doc.get("author", "")),
                "tags": [str(t) for t in (doc.get("tags") or [])],
                "falsepositives": [str(t) for t in (doc.get("falsepositives") or [])],
                "logsource": doc.get("logsource") or {},
                "detections": det,
                "condition": cond,
            })
        except Exception as exc:
            errors.append({"file": p.name, "error": str(exc)[:240]})
    _RULES = {"rules": rules, "errors": errors, "sigma_version": sigma_version, "validated": validator is not None}
    return _RULES


def engine_info() -> dict:
    data = load_rules()
    return {
        "version": data.get("sigma_version", ""),
        "validated_by_pysigma": bool(data.get("validated")),
        "rule_count": len(data["rules"]),
        "error_count": len(data["errors"]),
        "errors": data["errors"],
    }


def _get_field(event: dict, field: str):
    if field in event:
        return event[field]
    low = field.lower()
    for k, v in event.items():
        if str(k).lower() == low:
            return v
    cur = event
    for part in field.split("."):
        if isinstance(cur, dict):
            if part in cur:
                cur = cur[part]
                continue
            hit = None
            for k in cur:
                if str(k).lower() == part.lower():
                    hit = cur[k]
                    break
            if hit is None:
                return _MISSING
            cur = hit
        else:
            return _MISSING
    return cur


def _plain(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if v is None:
        return ""
    return str(v)


def _glob(pattern: str, value: str) -> bool:
    p = pattern.lower()
    v = value.lower()
    rx = ""
    for ch in p:
        if ch == "*":
            rx += ".*"
        elif ch == "?":
            rx += "."
        else:
            rx += re.escape(ch)
    try:
        return re.fullmatch(rx, v, re.DOTALL | re.IGNORECASE) is not None
    except re.error:
        return p == v


def _one_match(field_val, expected, mods: list[str]) -> bool:
    mods = [m.lower() for m in mods]
    if field_val is _MISSING:
        if "exists" in mods:
            return bool(expected) is False
        return False
    if expected is None:
        if "exists" in mods:
            return False
        return field_val is None
    if "exists" in mods:
        present = field_val is not None and str(field_val) != ""
        want = expected if isinstance(expected, bool) else str(expected).lower() in ("true", "1", "yes")
        return present == want
    for op in ("gte", "gt", "lte", "lt"):
        if op in mods:
            try:
                a = float(field_val)
                b = float(expected)
            except (TypeError, ValueError):
                return False
            return {"gte": a >= b, "gt": a > b, "lte": a <= b, "lt": a < b}[op]
    if "cidr" in mods:
        try:
            ip = ipaddress.ip_address(str(field_val).strip())
            return ip in ipaddress.ip_network(str(expected), strict=False)
        except ValueError:
            return False
    if "re" in mods:
        try:
            return re.search(str(expected), _plain(field_val), re.IGNORECASE) is not None
        except re.error:
            return False
    if "base64" in mods or "base64url" in mods or "base64offset" in mods:
        import base64
        try:
            raw = str(expected).encode("utf-8")
            if "base64offset" in mods:
                variants = [base64.b64encode(raw[i:] + raw[:i]).decode().rstrip("=") for i in range(3)]
                return any(v in _plain(field_val) for v in variants)
            enc = base64.urlsafe_b64encode(raw) if "base64url" in mods else base64.b64encode(raw)
            return enc.decode().rstrip("=") in _plain(field_val)
        except Exception:
            return False

    pattern = _plain(expected)
    if pattern.lower().startswith("windash"):
        pass
    if "contains" in mods:
        pattern = "*" + pattern + "*"
    elif "startswith" in mods:
        pattern = pattern + "*"
    elif "endswith" in mods:
        pattern = "*" + pattern
    if isinstance(field_val, list):
        return any(_compare_scalar(item, pattern) for item in field_val)
    return _compare_scalar(field_val, pattern)


def _compare_scalar(field_val, pattern: str) -> bool:
    if isinstance(field_val, (int, float)) and not isinstance(field_val, bool):
        try:
            return float(field_val) == float(pattern)
        except (TypeError, ValueError):
            pass
    if isinstance(field_val, bool):
        return _plain(field_val).lower() == str(pattern).lower()
    if "*" in pattern or "?" in pattern:
        return _glob(pattern, _plain(field_val))
    return _plain(field_val).lower() == pattern.lower()


def _match_item(event: dict, key: str, expected) -> bool:
    parts = str(key).split("|")
    field = parts[0]
    mods = [p.lower() for p in parts[1:] if p]
    want_all = "all" in mods
    mods = [m for m in mods if m != "all"]
    if field == "":
        return False
    values = expected if isinstance(expected, list) else [expected]
    outcomes = [_one_match(_get_field(event, field), exp, mods) for exp in values]
    return all(outcomes) if want_all else any(outcomes)


def _match_detection(det, event: dict) -> bool:
    if isinstance(det, dict):
        return all(_match_item(event, k, v) for k, v in det.items())
    if isinstance(det, list):
        if det and all(isinstance(x, dict) for x in det):
            return any(_match_detection(x, event) for x in det)
        blob = json.dumps(event, default=str).lower()
        return any(str(x).lower() in blob for x in det)
    return False


_TOKEN_RE = re.compile(r"\(|\)|[A-Za-z0-9_.*$:-]+")


class _CondParser:
    def __init__(self, condition: str, detections: dict, event: dict):
        self.tokens = _TOKEN_RE.findall(condition or "")
        self.pos = 0
        self.detections = detections
        self.event = event

    def peek(self, offset: int = 0):
        i = self.pos + offset
        return self.tokens[i] if i < len(self.tokens) else None

    def take(self):
        tok = self.peek()
        self.pos += 1
        return tok

    def parse(self) -> bool:
        if not self.tokens:
            return False
        val = self.parse_or()
        if self.pos != len(self.tokens):
            return False
        return bool(val)

    def parse_or(self) -> bool:
        val = self.parse_and()
        while self.peek() and self.peek().lower() == "or":
            self.take()
            rhs = self.parse_and()
            val = val or rhs
        return val

    def parse_and(self) -> bool:
        val = self.parse_not()
        while self.peek() and self.peek().lower() == "and":
            self.take()
            rhs = self.parse_not()
            val = val and rhs
        return val

    def parse_not(self) -> bool:
        if self.peek() and self.peek().lower() == "not":
            self.take()
            return not self.parse_not()
        return self.parse_primary()

    def parse_primary(self) -> bool:
        tok = self.peek()
        if tok is None:
            return False
        if tok == "(":
            self.take()
            val = self.parse_or()
            if self.peek() == ")":
                self.take()
            return val
        low = tok.lower()
        if low in ("1", "any", "all") and (self.peek(1) or "").lower() == "of":
            quant = self.take().lower()
            self.take()
            target = self.take() or ""
            return self._quantifier(quant, target)
        self.take()
        name = tok.lstrip("$")
        if name in self.detections:
            return _match_detection(self.detections[name], self.event)
        return False

    def _quantifier(self, quant: str, target: str) -> bool:
        t = target.lstrip("$")
        names: list[str]
        if t.lower() == "them":
            names = list(self.detections.keys())
        elif "*" in t or "?" in t:
            names = [n for n in self.detections if fnmatch.fnmatch(n, t)]
        else:
            names = [t] if t in self.detections else []
        if not names:
            return False
        vals = [_match_detection(self.detections[n], self.event) for n in names]
        if quant == "all":
            return all(vals)
        return any(vals)


def match_event(event: dict) -> list[dict]:
    """Return the Sigma rules that match one workspace event."""
    data = load_rules()
    out = []
    for rule in data["rules"]:
        try:
            if _CondParser(rule["condition"], rule["detections"], event).parse():
                out.append({
                    "id": rule["id"], "title": rule["title"], "description": rule["description"],
                    "level": rule["level"], "tags": rule["tags"], "file": rule["file"],
                    "falsepositives": rule["falsepositives"],
                })
        except Exception:
            continue
    return out


def alert_severity(rule: dict) -> str | None:
    """Map a Sigma level to Hold's alert severity.

    Only high and critical rules alert the owner. Medium and low matches stay in
    the audit log so routine actions do not bury the alerts that matter.
    """
    level = (rule.get("level") or "").lower()
    if level in ("critical", "high"):
        return "HOLD"
    return None

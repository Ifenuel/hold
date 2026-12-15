"""Passwords, signed session tokens, device token hashes, RBAC and default policy."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time

ROLES = ("owner", "admin", "analyst", "viewer")
ROLE_RANK = {"viewer": 1, "analyst": 2, "admin": 3, "owner": 4}

DEFAULT_POLICY = {
    "scan_files": True,
    "file_upload": False,
    "clamav": True,
    "yara": True,
    "check_installed_apps": True,
    "report_interval_minutes": 60,
    "sms_module": False,
    "quarantine_mail": False,
    "allow_sideload": False,
    "block_unknown_sources": True,
}

POLICY_SCHEMA = {
    "scan_files": bool,
    "file_upload": bool,
    "clamav": bool,
    "yara": bool,
    "check_installed_apps": bool,
    "report_interval_minutes": int,
    "sms_module": bool,
    "quarantine_mail": bool,
    "allow_sideload": bool,
    "block_unknown_sources": bool,
}

SEVERITY_WEIGHT = {"critical": 40, "high": 25, "medium": 10, "low": 3, "info": 0}


class AuthError(Exception):
    def __init__(self, message: str, status: int = 401):
        super().__init__(message)
        self.status = status


def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def hash_password(password: str, salt: bytes | None = None) -> tuple[str, str]:
    salt = salt or os.urandom(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return b64e(salt), b64e(digest)


def verify_password(password: str, salt_b64: str, hash_b64: str) -> bool:
    try:
        salt = b64d(salt_b64)
        expected = b64d(hash_b64)
    except Exception:
        return False
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return hmac.compare_digest(digest, expected)


def hash_token(token: str) -> str:
    return hashlib.sha256((token or "").encode("utf-8")).hexdigest()


def new_token(prefix: str) -> str:
    return prefix + "_" + secrets.token_urlsafe(32)


def sign_session(payload: dict, secret: str, ttl_seconds: int) -> str:
    body = dict(payload)
    body["exp"] = int(time.time()) + int(ttl_seconds)
    raw = b64e(json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = hmac.new(secret.encode("utf-8"), raw.encode("ascii"), hashlib.sha256).hexdigest()
    return raw + "." + sig


def verify_session(token: str, secret: str) -> dict | None:
    if not token or "." not in token:
        return None
    raw, sig = token.rsplit(".", 1)
    good = hmac.new(secret.encode("utf-8"), raw.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, good):
        return None
    try:
        payload = json.loads(b64d(raw).decode("utf-8"))
    except Exception:
        return None
    if not isinstance(payload, dict) or int(payload.get("exp", 0)) < int(time.time()):
        return None
    return payload


def validate_policy(settings: dict) -> dict:
    if not isinstance(settings, dict):
        raise AuthError("Policy must be an object.", 422)
    merged = dict(DEFAULT_POLICY)
    for key, value in settings.items():
        if key not in POLICY_SCHEMA:
            raise AuthError("Unknown policy setting: %s" % key, 422)
        allowed = POLICY_SCHEMA[key]
        if allowed is bool:
            if not isinstance(value, bool):
                raise AuthError("Policy setting %s must be true or false." % key, 422)
        elif allowed is int:
            if isinstance(value, bool) or not isinstance(value, int) or not (1 <= value <= 1440):
                raise AuthError("Policy setting %s must be a number from 1 to 1440." % key, 422)
        merged[key] = value
    return merged


def risk_from_findings(findings: list[dict]) -> int:
    score = 0
    for f in findings or []:
        sev = str(f.get("severity", "low")).lower()
        score += SEVERITY_WEIGHT.get(sev, 0)
    return min(100, score)


def role_allows(role: str, minimum: str) -> bool:
    return ROLE_RANK.get(role, 0) >= ROLE_RANK.get(minimum, 99)

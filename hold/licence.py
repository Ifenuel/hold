"""Free daily limit and signed licence keys for self-installed copies."""
from __future__ import annotations

import base64
import json
import os
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

DEFAULT_DAILY_LIMIT = 25
PUBLIC_KEY_B64 = "yyHv96JH6jx5WysJV3Uydfim7v3jXgLHmE7qIoGYk88="


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def verify_licence(token: str, public_key_b64: str | None = None) -> dict | None:
    token = (token or "").strip()
    if not token or "." not in token:
        return None
    try:
        body, sig = token.split(".", 1)
        pub = Ed25519PublicKey.from_public_bytes(_b64d(public_key_b64 or PUBLIC_KEY_B64))
        pub.verify(_b64d(sig), _b64d(body))
    except (ValueError, InvalidSignature, Exception):
        return None
    try:
        payload = json.loads(_b64d(body).decode("utf-8"))
    except Exception:
        return None
    if not isinstance(payload, dict) or payload.get("v") != 1:
        return None
    try:
        limit = int(payload.get("daily_limit", 0))
    except Exception:
        return None
    if limit < DEFAULT_DAILY_LIMIT:
        return None
    expires = str(payload.get("expires", "") or "")
    if expires and expires < time.strftime("%Y-%m-%d", time.gmtime()):
        return None
    return payload


def _token(data_dir: str | Path | None) -> str:
    token = (os.environ.get("HOLD_LICENSE_KEY", "") or os.environ.get("HOLD_LICENSE", "")).strip()
    if token:
        return token
    if data_dir:
        base = Path(data_dir)
        for name in ("hold-license.key", "licence.key"):
            path = base / name
            if path.is_file():
                try:
                    return path.read_text(encoding="utf-8").strip()
                except Exception:
                    return ""
    return ""


def daily_limit(data_dir: str | Path | None = None) -> int:
    payload = verify_licence(_token(data_dir))
    if payload:
        try:
            return max(DEFAULT_DAILY_LIMIT, int(payload["daily_limit"]))
        except Exception:
            return DEFAULT_DAILY_LIMIT
    return DEFAULT_DAILY_LIMIT


def licence_info(data_dir: str | Path | None = None) -> dict:
    payload = verify_licence(_token(data_dir)) or {}
    return {"valid": bool(payload), "id": payload.get("id", ""), "daily_limit": daily_limit(data_dir),
            "expires": payload.get("expires", "")}

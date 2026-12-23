"""Second code for workspace sign-in. The secret stays on the server. The phone only shows the code."""
from __future__ import annotations

import hashlib
import hmac
import os
import struct
import time
import urllib.parse


def required() -> bool:
    return os.environ.get("HOLD_REQUIRE_MFA", "1").strip() != "0"


def clean_code(code: str) -> str:
    return "".join(ch for ch in (code or "").strip() if ch.isalnum())


def totp(secret: bytes, when: float | None = None, step: int = 30) -> str:
    counter = int((time.time() if when is None else when) // step)
    digest = hmac.new(secret, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(number % 1000000).zfill(6)


def totp_ok(secret: bytes, code: str, when: float | None = None) -> bool:
    text = clean_code(code)
    if len(text) != 6 or not text.isdigit():
        return False
    now = time.time() if when is None else when
    for drift in (-30, 0, 30):
        if hmac.compare_digest(totp(secret, now + drift), text):
            return True
    return False


def recovery_hash(code: str) -> str:
    return hashlib.sha256(("hold-recovery:" + clean_code(code).lower()).encode()).hexdigest()


def otpauth(email: str, secret_b32: str) -> str:
    label = urllib.parse.quote("Hold:" + (email or "workspace"))
    return "otpauth://totp/%s?secret=%s&issuer=Hold&digits=6&period=30" % (label, secret_b32)


def grouped(secret_b32: str) -> str:
    text = secret_b32 or ""
    return " ".join(text[i:i + 4] for i in range(0, len(text), 4))

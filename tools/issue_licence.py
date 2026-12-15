#!/usr/bin/env python3
"""Issue a signed Hold licence key. Keep the private key out of the repo."""
import argparse
import base64
import json
import os
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def main() -> int:
    p = argparse.ArgumentParser(description="Issue a Hold licence key.")
    p.add_argument("--id", required=True, help="Customer or install name")
    p.add_argument("--daily-limit", type=int, default=1000)
    p.add_argument("--expires", default="", help="YYYY-MM-DD, or blank for no expiry")
    p.add_argument("--private-key", default=os.environ.get("HOLD_LICENSE_PRIVATE_KEY", ""))
    p.add_argument("--private-key-file", default="")
    args = p.parse_args()
    raw_key = args.private_key.strip()
    if not raw_key and args.private_key_file:
        raw_key = Path(args.private_key_file).read_text(encoding="utf-8").strip()
    if not raw_key:
        raise SystemExit("Set HOLD_LICENSE_PRIVATE_KEY or pass --private-key-file.")
    key = Ed25519PrivateKey.from_private_bytes(base64.urlsafe_b64decode(raw_key + "=" * (-len(raw_key) % 4)))
    payload = {"v": 1, "id": args.id.strip(), "daily_limit": max(25, int(args.daily_limit))}
    if args.expires.strip():
        payload["expires"] = args.expires.strip()
    payload["issued"] = time.strftime("%Y-%m-%d", time.gmtime())
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    sig = key.sign(body)
    print(b64e(body) + "." + b64e(sig))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

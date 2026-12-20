#!/usr/bin/env python3
"""Download the local AI text model into models/scam-detector.

Usage:
    python3 scripts/download-ai-model.py

The model is MIT licensed. It runs on the local computer or server. Hold does
not send message text to Hugging Face or to any other third party.
"""
from __future__ import annotations

import hashlib
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / "models" / "scam-detector"
BASE = "https://huggingface.co/hamadurrehman62/scam-detector-distilroberta/resolve/main/"
FILES = {
    "model.onnx": {"size": 82522752, "sha256": "0b53b6ad29d88cf50c307b297402fa2def2541bcdd4da9f007d52dc9c88ca840"},
    "tokenizer.json": {"size": 3558643, "sha256": "727009a8214ddfa5af1deedf1006d4d06e8e51e54aa5f03566263d4e19bfcdce"},
    "config.json": {"size": 273, "sha256": "e15f6c168d0bb6caaa09ecc4ab4b2d97781272ae589fcc305770853b90d3473a"},
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def good(path: Path, meta: dict) -> bool:
    return path.is_file() and path.stat().st_size == meta["size"] and sha256(path) == meta["sha256"]


def main() -> int:
    TARGET.mkdir(parents=True, exist_ok=True)
    for name, meta in FILES.items():
        path = TARGET / name
        if good(path, meta):
            print("ok", name)
            continue
        print("downloading", name, "...", flush=True)
        tmp = path.with_suffix(path.suffix + ".part")
        urllib.request.urlretrieve(BASE + name, tmp)
        if not good(tmp, meta):
            tmp.unlink(missing_ok=True)
            print("bad file", name, file=sys.stderr)
            return 1
        tmp.replace(path)
        print("ok", name)
    print("local AI model ready at", TARGET)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

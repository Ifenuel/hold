"""Local AI text check for email and SMS.

Hold runs a small open-source classifier on the device or server. No message
text is sent to a third party. The model is a three-way classifier:
legitimate, spam or phishing.

Model: hamadurrehman62/scam-detector-distilroberta (MIT License)
Source: https://huggingface.co/hamadurrehman62/scam-detector-distilroberta
The text preparation follows the MIT-licensed preprocessing in
https://github.com/hamad470/spam-detector.

The AI check is a second opinion. It can add a small score change only when
the rule checks already found something. It never removes a rule finding.
"""
from __future__ import annotations

import json
import os
import re
import threading
import unicodedata
from pathlib import Path

from . import config

MODEL_NAME = "hamadurrehman62/scam-detector-distilroberta"
MODEL_LICENSE = "MIT"
MODEL_FILES = ("model.onnx", "tokenizer.json", "config.json")
PHISHING_THRESHOLD = 0.97
MIN_RULE_SCORE = 10
MAX_DELTA = 10

_LOCK = threading.Lock()
_SESSION = None
_TOKENIZER = None
_MODEL_CONFIG = None
_LOAD_ERROR = ""


def model_dir() -> Path:
    raw = (os.environ.get("HOLD_AI_MODEL_DIR") or "").strip()
    if raw:
        return Path(raw)
    return config.BASE_DIR / "models" / "scam-detector"


def model_files_ready(folder: Path | None = None) -> bool:
    folder = folder or model_dir()
    return all((folder / name).is_file() and (folder / name).stat().st_size > 0 for name in MODEL_FILES)


def status() -> dict:
    folder = model_dir()
    ready = model_files_ready(folder)
    return {
        "model": MODEL_NAME,
        "license": MODEL_LICENSE,
        "ready": ready,
        "model_dir": str(folder),
        "error": _LOAD_ERROR if not ready else "",
    }


def _load():
    global _SESSION, _TOKENIZER, _MODEL_CONFIG, _LOAD_ERROR
    if _SESSION is not None and _TOKENIZER is not None and _MODEL_CONFIG is not None:
        return _SESSION, _TOKENIZER, _MODEL_CONFIG
    folder = model_dir()
    if not model_files_ready(folder):
        _LOAD_ERROR = "Local AI model files are not installed."
        return None, None, None
    try:
        import numpy as np  # noqa: F401
        import onnxruntime as ort
        from tokenizers import Tokenizer

        cfg = json.loads((folder / "config.json").read_text(encoding="utf-8"))
        tok = Tokenizer.from_file(str(folder / "tokenizer.json"))
        pad_id = tok.token_to_id("<pad>")
        tok.enable_padding(pad_id=pad_id, pad_token="<pad>")
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = max(1, min(4, os.cpu_count() or 1))
        sess = ort.InferenceSession(str(folder / "model.onnx"), opts, providers=["CPUExecutionProvider"])
        _SESSION, _TOKENIZER, _MODEL_CONFIG, _LOAD_ERROR = sess, tok, cfg, ""
    except Exception as exc:  # A missing model must never stop a mail check.
        _LOAD_ERROR = "Local AI model could not load: %s" % exc
        return None, None, None
    return _SESSION, _TOKENIZER, _MODEL_CONFIG


_CONFUSABLES = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i",
        "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P",
        "С": "C", "Т": "T", "Х": "X", "ο": "o", "α": "a", "ν": "v",
    }
)
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_WORDISH = re.compile(r"\S+")
_SPACED_OUT = re.compile(r"\b[A-Za-z]([.\-_* ])[A-Za-z](?:\1[A-Za-z])+\b(?![.\-_*][A-Za-z])")
_ZERO_WIDTH = re.compile("[\u200b-\u200f\u2060\ufeff]")
_EMAIL_TOKEN = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
_TAGS = (
    (re.compile(r"[\w.+-]+@[\w-]+(\.[\w-]+)+"), " xxemail "),
    (
        re.compile(r"(https?://|www\.)\S+|\b\S+\.(com|co\.uk|net|org|ly|info|biz|io|xyz|top)\b", re.I),
        " xxurl ",
    ),
    (re.compile(r"\+?\d[\d\s-]{7,}\d"), " xxphone "),
    (
        re.compile(r"[£$€]\s?\d[\d,.]*|\d[\d,.]*\s?([£$€]|pounds\b|gbp\b|usd\b|dollars\b)", re.I),
        " xxmoney ",
    ),
    (re.compile(r"\b(19[89]\d|20[0-3]\d)\b"), " xxyear "),
)
_SPACE_BEFORE = re.compile(r"\s+([,.;:!?%)\]}'])")
_SPACE_AFTER = re.compile(r"([(\[{$£€])\s+")
_LIST_TAG = re.compile(r"^(subject:\s*)((re|fwd?):\s*)*\[[^\]]{2,30}\]\s*", re.I | re.M)
_LIST_FOOTER = re.compile(
    r"^.*(mailman/listinfo|mailing list|list-unsubscribe|_{20,}|-{20,}).*$", re.I | re.M
)
_IDENTITY = re.compile(r"\b(jose|monkey|nazario|enron|kaminski|vince|ect|hou)\b", re.I)


def _deleet(token: str) -> str:
    if _EMAIL_TOKEN.search(token):
        return token
    has_alpha = any(c.isalpha() for c in token)
    mostly_digits = sum(c.isdigit() for c in token) > len(token) / 2
    return token.translate(_LEET) if has_alpha and not mostly_digits else token


def _normalise(text: str) -> str:
    text = _ZERO_WIDTH.sub("", unicodedata.normalize("NFKC", text))
    text = text.translate(_CONFUSABLES)
    text = _SPACED_OUT.sub(lambda m: re.sub(r"[.\-_* ]", "", m.group()), text)
    return _WORDISH.sub(lambda m: _deleet(m.group()), text)


def _tag_entities(text: str) -> str:
    for pattern, tag in _TAGS:
        text = pattern.sub(tag, text)
    return text


def _scrub_email(text: str) -> str:
    text = _EMAIL_TOKEN.sub(" xxemail ", text)
    text = _LIST_FOOTER.sub(" ", _LIST_TAG.sub(r"\1", text))
    text = text.lower()
    text = _SPACE_AFTER.sub(r"\1", _SPACE_BEFORE.sub(r"\1", text))
    return _IDENTITY.sub(" ", text)


def prepare(text: str, domain: str = "email") -> str:
    text = _normalise(str(text or ""))
    if domain == "email":
        text = _scrub_email(text)
    return "[%s] %s" % (domain, " ".join(_tag_entities(text).split()))


def classify(text: str, domain: str = "email") -> dict:
    """Classify one message. Returns checked=False when the model is not installed."""
    domain = "sms" if (domain or "").lower() in ("sms", "call", "text") else "email"
    out = {
        "checked": False,
        "model": MODEL_NAME,
        "label": "",
        "probabilities": {},
        "phishing": None,
        "spam": None,
        "legitimate": None,
        "note": "Local AI text check is not installed.",
    }
    if not text or not str(text).strip():
        out["note"] = "No text to classify."
        return out
    if not model_files_ready():
        out["note"] = _LOAD_ERROR or "Local AI model files are not installed."
        return out
    with _LOCK:
        sess, tok, cfg = _load()
        if sess is None or tok is None or cfg is None:
            out["note"] = _LOAD_ERROR or "Local AI model files are not installed."
            return out
        try:
            import numpy as np

            tok.enable_truncation(int((cfg.get("max_len") or {}).get(domain, 256)))
            enc = tok.encode(prepare(text, domain))
            feed = {
                "input_ids": np.array([enc.ids], dtype=np.int64),
                "attention_mask": np.array([enc.attention_mask], dtype=np.int64),
            }
            logits = sess.run(["logits"], feed)[0] / float(cfg.get("temperature") or 1.0)
            logits = logits - logits.max(axis=1, keepdims=True)
            probs = np.exp(logits) / np.exp(logits).sum(axis=1, keepdims=True)
            labels = list(cfg.get("labels") or ["legit", "spam", "phishing"])
            mapping = {str(label).lower(): float(probs[0][i]) for i, label in enumerate(labels)}
            phishing = float(mapping.get("phishing", 0.0))
            spam = float(mapping.get("spam", 0.0))
            legit = float(mapping.get("legit", mapping.get("legitimate", 0.0)))
            top = max(mapping.items(), key=lambda item: item[1])[0] if mapping else ""
            out.update(
                {
                    "checked": True,
                    "label": top,
                    "probabilities": {k: round(v, 4) for k, v in mapping.items()},
                    "phishing": round(phishing, 4),
                    "spam": round(spam, 4),
                    "legitimate": round(legit, 4),
                    "note": "Local AI text model. No message text left this device or server.",
                }
            )
        except Exception as exc:
            out["note"] = "Local AI text check failed: %s" % exc
    return out


def _recompute_verdict(score: int, has_high: bool) -> str:
    if has_high or score >= 40:
        return "HOLD"
    if score >= 15:
        return "CHECK"
    return "OK"


def apply_email(report: dict) -> dict:
    """Add the local AI text check to a finished email report.

    The model only adds up to 10 points when the rules already found something.
    It does not flag a clean message by itself, because legitimate bank alerts
    often contain phrases such as PIN, OTP and verify. It never removes a
    finding or lowers a high-risk HOLD.
    """
    info = {
        "checked": False,
        "model": MODEL_NAME,
        "label": "",
        "phishing": None,
        "spam": None,
        "legitimate": None,
        "delta": 0,
        "applied": False,
        "note": "Local AI text check is not installed.",
    }
    if report.get("own_mail"):
        info["note"] = "Hold's own mail skips the AI text check."
        report["ai_text"] = info
        return report
    email = report.get("email") or {}
    subject = str(email.get("subject") or "")
    body = str(report.get("body_excerpt") or "")
    result = classify("Subject: %s\n\n%s" % (subject, body), "email")
    info.update(
        {
            "checked": bool(result.get("checked")),
            "label": result.get("label") or "",
            "phishing": result.get("phishing"),
            "spam": result.get("spam"),
            "legitimate": result.get("legitimate"),
            "note": result.get("note") or "",
        }
    )
    if not result.get("checked"):
        report["ai_text"] = info
        return report
    probability = float(result.get("phishing") or 0.0)
    base_score = int(report.get("score") or 0)
    base_verdict = str(report.get("verdict") or "OK")
    findings = report.get("findings") or []
    has_high = any(item.get("severity") == "high" for item in findings)
    if probability >= PHISHING_THRESHOLD and base_score >= MIN_RULE_SCORE and base_score < 40 and not has_high:
        delta = min(MAX_DELTA, max(1, int(round((probability - 0.90) * 100))))
        new_score = min(120, base_score + delta)
        new_verdict = _recompute_verdict(new_score, has_high)
        info["delta"] = int(delta)
        info["score"] = new_score
        info["verdict"] = new_verdict
        if new_score != base_score:
            report["score"] = new_score
            info["applied"] = True
            report["ai_text"] = info
            report.setdefault("summary", []).append(
                "Local AI text check added %d point%s. It did not remove any rule finding." % (
                    delta, "" if abs(delta) == 1 else "s",
                )
            )
        if new_verdict != base_verdict:
            report["verdict"] = new_verdict
            if new_verdict == "HOLD":
                report["headline"] = "Stop. The message text matches a known phishing pattern."
                report["summary"] = [
                    "The local AI text check found a strong phishing pattern, and the rule checks also found a problem.",
                    "Do not pay, click or reply until you confirm the sender by phone.",
                ] + [s for s in report.get("summary", []) if "red flag" not in s.lower() and "warning" not in s.lower()][:1]
            elif new_verdict == "CHECK":
                report["headline"] = "Be careful. The message text looks suspicious."
                report["summary"] = [
                    "The local AI text check found a phishing pattern. Confirm the sender by phone before you act."
                ] + [s for s in report.get("summary", []) if "red flag" not in s.lower()][:1]
    report["ai_text"] = info
    return report


def apply_message(report: dict, text: str = "", kind: str = "") -> dict:
    """Add the local AI check to an SMS or call transcript report."""
    info = {
        "checked": False,
        "model": MODEL_NAME,
        "label": "",
        "phishing": None,
        "spam": None,
        "legitimate": None,
        "delta": 0,
        "applied": False,
        "note": "Local AI text check is not installed.",
    }
    text = str(text or report.get("text") or report.get("excerpt") or "")
    if not text:
        report["ai_text"] = info
        return report
    kind = str(kind or report.get("kind") or "sms").lower()
    kind = "sms" if kind in ("sms", "text") else "call"
    result = classify(text, "sms" if kind == "sms" else "email")
    info.update(
        {
            "checked": bool(result.get("checked")),
            "label": result.get("label") or "",
            "phishing": result.get("phishing"),
            "spam": result.get("spam"),
            "legitimate": result.get("legitimate"),
            "note": result.get("note") or "",
        }
    )
    if result.get("checked"):
        probability = float(result.get("phishing") or 0.0)
        findings = report.get("findings") or []
        base_score = int(report.get("score") or 0)
        base_verdict = str(report.get("verdict") or "OK")
        if probability >= PHISHING_THRESHOLD and base_score >= MIN_RULE_SCORE and base_verdict == "CHECK":
            delta = min(MAX_DELTA, max(1, int(round((probability - 0.90) * 100))))
            info["delta"] = int(delta)
            info["applied"] = delta > 0
            report["score"] = base_score + delta
            if report["score"] >= 40 or any(f.get("severity") == "high" for f in findings):
                report["verdict"] = "HOLD"
                report["summary"] = [
                    "The local AI text check found a strong phishing pattern, and the rule checks also found a problem.",
                    "Do not send money, share codes or call the number back until you confirm.",
                ]
    report["ai_text"] = info
    return report

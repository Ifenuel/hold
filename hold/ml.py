"""Learned pattern layer for email checks.

Hold starts with explicit rules. The rule findings, sender checks and link checks
remain the base. This module adds a small sparse logistic regression model that
learns from the feedback labels a workspace gives on real cases. It changes the
score by a limited amount and never removes a rule finding.

No third party service is called. The model is stored with the workspace data.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from datetime import datetime, timezone

FEATURE_VERSION = 1
MIN_EXAMPLES = 8
MIN_PER_CLASS = 2
MAX_EXAMPLES = 4000
MAX_DELTA = 10
MAX_NEGATIVE_DELTA = 8

_STOP = set(
    "the and for you your are this that with from have will can not but our has was were they their them there here what when where which who how all any could did does doing had having him his she should so some such than then too very just into over under about after before again further once please dear hello".split()
)
_SHORTENERS = {
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rb.gy", "shorturl.at", "lnkd.in", "tiny.cc", "rebrand.ly",
}


def _hash8(value: str) -> str:
    return hashlib.blake2b(value.encode("utf-8", errors="ignore"), digest_size=4).hexdigest()


def _add(features: dict, key: str, value: float = 1.0) -> None:
    if not key:
        return
    features[key] = features.get(key, 0.0) + float(value)


def extract_features(report: dict) -> dict:
    """Turn one finished report into named and hashed numeric features."""
    f: dict[str, float] = {}
    findings = report.get("findings") or []
    for item in findings:
        code = str(item.get("code") or "unknown")[:40]
        _add(f, "finding:" + code)
    for sev in ("high", "medium", "low"):
        count = sum(1 for item in findings if item.get("severity") == sev)
        if count:
            _add(f, "severity:" + sev, min(count, 5) / 5.0)
    if findings:
        _add(f, "findings_count", min(len(findings), 8) / 8.0)

    email = report.get("email") or {}
    domain = str(email.get("from_domain") or "").lower()
    if email.get("reply_to_addr"):
        _add(f, "reply_to")
        if str(email.get("reply_to_domain") or "").lower() not in ("", domain):
            _add(f, "reply_to_mismatch")
    return_path = str(email.get("return_path") or "").lower()
    if return_path and domain and domain not in return_path:
        _add(f, "return_path_mismatch")

    links = report.get("links") or []
    if links:
        _add(f, "links_count", min(len(links), 10) / 10.0)
    mismatches = sum(1 for item in links if item.get("mismatch"))
    if mismatches:
        _add(f, "links_mismatch", min(mismatches, 5) / 5.0)
    shorts = sum(1 for item in links if str(item.get("domain") or "").lower() in _SHORTENERS)
    if shorts:
        _add(f, "short_links", min(shorts, 5) / 5.0)
    for item in links[:8]:
        text = str(item.get("text") or "").lower()
        if any(word in text for word in ("login", "log in", "verify", "account", "password", "update", "secure", "sign in")):
            _add(f, "link_text_action")
        if item.get("file_host"):
            _add(f, "file_host")
        if item.get("url_ext"):
            _add(f, "url_ext:" + str(item.get("url_ext"))[:10].lower())

    payments = report.get("payments") or {}
    if payments.get("is_payment"):
        _add(f, "is_payment")
    for word in payments.get("keywords") or []:
        _add(f, "pay_word:" + str(word).lower()[:24], 0.5)
    for word in payments.get("change_words") or []:
        _add(f, "change_word:" + str(word).lower()[:24], 0.5)
    if payments.get("urgency_words"):
        _add(f, "has_urgency", min(len(payments["urgency_words"]), 4) / 4.0)
    accounts = payments.get("accounts") or []
    if accounts:
        _add(f, "accounts", min(len(accounts), 3) / 3.0)
    amounts = payments.get("amounts") or []
    if amounts:
        _add(f, "amounts", min(len(amounts), 3) / 3.0)
    bank = payments.get("bank_check") or {}
    if bank.get("checked"):
        if bank.get("match") is True:
            _add(f, "bank_check=matches")
        elif bank.get("match") is False:
            _add(f, "bank_check=differs")
        else:
            _add(f, "bank_check=unknown")

    attachments = report.get("attachments") or []
    if attachments:
        _add(f, "attachments_count", min(len(attachments), 5) / 5.0)
    for item in attachments[:5]:
        if isinstance(item, str):
            name = item.lower()
        elif isinstance(item, dict):
            name = str(item.get("name") or item.get("filename") or "").lower()
        else:
            name = ""
        ext = name.rsplit(".", 1)[-1] if "." in name else ""
        if ext:
            _add(f, "attachment_ext:" + ext[:10])
    files = report.get("files") or []
    for item in files[:5]:
        verdict = item.get("verdict") if isinstance(item, dict) else ""
        if verdict == "HOLD":
            _add(f, "file_verdict_hold")
        elif verdict == "CHECK":
            _add(f, "file_verdict_check")
    qr_codes = report.get("qr_codes") or []
    if qr_codes:
        _add(f, "qr_codes", min(len(qr_codes), 3) / 3.0)
    ai_style = report.get("ai_style") or {}
    if ai_style.get("score"):
        _add(f, "ai_style", min(float(ai_style.get("score") or 0), 6) / 6.0)
    forwarded = report.get("forwarded") or {}
    if forwarded.get("from_addr"):
        _add(f, "forwarded")

    body = (str(email.get("subject") or "") + " " + str(report.get("body_excerpt") or "")).lower()
    _add(f, "body_length", min(len(body), 4000) / 4000.0)
    words = re.findall(r"[a-zA-ZÀ-ÿ0-9_]{3,}", body)
    words = [w for w in words if w not in _STOP][:160]
    counts: dict[str, int] = {}
    for word in words:
        counts[word] = counts.get(word, 0) + 1
    for word, count in counts.items():
        _add(f, "word:" + _hash8(word), 1.0 + math.log(count))
    for left, right in zip(words, words[1:]):
        _add(f, "bigram:" + _hash8(left + " " + right), 0.8)
    return {k: round(v, 4) for k, v in f.items()}

def _sigmoid(value: float) -> float:
    value = max(-30.0, min(30.0, value))
    return 1.0 / (1.0 + math.exp(-value))


def _dot(model: dict, features: dict) -> float:
    weights = model.get("weights") or {}
    total = float(model.get("bias") or 0.0)
    for key, value in features.items():
        weight = weights.get(key)
        if weight:
            total += float(weight) * float(value)
    return total


def _class_counts(samples: list[tuple[dict, int]]) -> tuple[int, int]:
    pos = sum(1 for _features, label in samples if int(label) == 1)
    return pos, len(samples) - pos


def _ready(samples: list[tuple[dict, int]]) -> bool:
    pos, neg = _class_counts(samples)
    return len(samples) >= MIN_EXAMPLES and pos >= MIN_PER_CLASS and neg >= MIN_PER_CLASS


def train_model(samples: list[tuple[dict, int]], epochs: int = 12, learning_rate: float = 0.07, l2: float = 0.006) -> dict:
    """Train a sparse logistic regression model from (features, label) pairs.

    Label 1 means phishing or fraud. Label 0 means legitimate. Training is
    deterministic and runs in memory. It uses class weights so a small number of
    legitimate examples still counts.
    """
    clean = [(dict(features or {}), 1 if int(label) else 0) for features, label in samples if int(label) in (0, 1)]
    if len(clean) > MAX_EXAMPLES:
        clean = clean[-MAX_EXAMPLES:]
    pos, neg = _class_counts(clean)
    model = {
        "version": FEATURE_VERSION,
        "examples": len(clean),
        "pos": pos,
        "neg": neg,
        "ready": _ready(clean),
        "bias": 0.0,
        "weights": {},
        "trained_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "note": "Learned only from feedback labels in this workspace. It changes the score by a small amount and never removes a rule finding or a high-risk warning.",
    }
    if not model["ready"]:
        model["note"] = "Hold needs at least %d labels, including %d legitimate and %d phishing, before the learned model starts." % (MIN_EXAMPLES, MIN_PER_CLASS, MIN_PER_CLASS)
        return model

    # Drop rare hashed wording and domain features. A feature that appears once
    # cannot teach a general pattern; it only memorises one email.
    doc_freq: dict[str, int] = {}
    for features, _label in clean:
        for key in features:
            doc_freq[key] = doc_freq.get(key, 0) + 1
    keep = set()
    for key, count in doc_freq.items():
        if key.startswith(("word:", "bigram:", "domain:", "link_domain:")):
            if count >= 3:
                keep.add(key)
        else:
            keep.add(key)
    clean = [({k: v for k, v in features.items() if k in keep}, label) for features, label in clean]

    weights: dict[str, float] = {}
    bias = 0.0
    n = len(clean)
    pos_weight = n / (2.0 * pos)
    neg_weight = n / (2.0 * neg)
    for epoch in range(epochs):
        rate = learning_rate / (1.0 + 0.08 * epoch)
        order = sorted(range(n), key=lambda i: hashlib.blake2b(("%d:%d" % (epoch, i)).encode(), digest_size=4).digest())
        for idx in order:
            features, label = clean[idx]
            score = bias + sum(weights.get(k, 0.0) * v for k, v in features.items())
            prob = _sigmoid(score)
            cw = pos_weight if label == 1 else neg_weight
            error = (prob - label) * cw
            bias -= rate * error
            for key, value in features.items():
                current = weights.get(key, 0.0)
                updated = current - rate * (error * value + l2 * current)
                if abs(updated) < 1e-6:
                    weights.pop(key, None)
                else:
                    weights[key] = updated

    correct = 0
    for features, label in clean:
        pred = 1 if _dot({"weights": weights, "bias": bias}, features) >= 0 else 0
        correct += int(pred == label)
    model["weights"] = {k: round(v, 5) for k, v in sorted(weights.items(), key=lambda kv: -abs(kv[1]))[:12000]}
    model["bias"] = round(bias, 5)
    model["train_accuracy"] = round(correct / n, 4)
    return model


def predict(model: dict | None, features: dict) -> float | None:
    if not model or not model.get("ready"):
        return None
    return _sigmoid(_dot(model, features))


def _human_feature(key: str) -> str:
    if key.startswith("finding:"):
        return "rule finding: " + key.split(":", 1)[1].replace("_", " ")
    if key.startswith("auth:"):
        return key.split(":", 1)[1].replace("=", ": ")
    if key.startswith("pay_word:"):
        return "payment wording: " + key.split(":", 1)[1].replace("_", " ")
    if key.startswith("change_word:"):
        return "bank change wording: " + key.split(":", 1)[1].replace("_", " ")
    if key.startswith("word:") or key.startswith("bigram:"):
        return "wording pattern"
    if key.startswith("domain:"):
        return "sender domain pattern"
    if key.startswith("link_domain:"):
        return "link domain pattern"
    if key.startswith("link_text_action"):
        return "sign-in wording in a link"
    if key.startswith("url_ext:"):
        return "link file ending: " + key.split(":", 1)[1]
    if key.startswith("attachment_ext:"):
        return "attachment ending: " + key.split(":", 1)[1]
    if key.startswith("tld:"):
        return "sender domain ending: " + key.split(":", 1)[1]
    return key.replace("_", " ").replace(":", ": ")


def top_contributors(model: dict, features: dict, label: int, limit: int = 3) -> list[dict]:
    weights = model.get("weights") or {}
    rows = []
    for key, value in features.items():
        weight = weights.get(key)
        if not weight:
            continue
        contribution = float(weight) * float(value)
        if contribution <= 0:
            continue
        rows.append((contribution, key, weight))
    rows.sort(reverse=True)
    grouped: dict[str, dict] = {}
    for contribution, key, weight in rows:
        label = _human_feature(key)
        item = grouped.setdefault(label, {"score": 0.0, "feature": label, "weight": 0.0, "value": 0.0, "count": 0})
        item["score"] += contribution
        item["weight"] += float(weight)
        item["value"] += float(features[key])
        item["count"] += 1
    ordered = sorted(grouped.values(), key=lambda item: -item["score"])[:limit]
    return [
        {"feature": item["feature"], "weight": round(item["weight"], 3),
         "value": round(item["value"], 2), "count": item["count"]}
        for item in ordered
    ]


def _recompute_verdict(score: int, has_high: bool) -> str:
    if has_high or score >= 40:
        return "HOLD"
    if score >= 15:
        return "CHECK"
    return "OK"


def apply_model(report: dict, model: dict | None, scope: str = "public") -> dict:
    """Add the learned signal to one finished rule report in place."""
    base_verdict = str(report.get("verdict") or "OK")
    base_score = int(report.get("score") or 0)
    info = {
        "applied": False,
        "ready": bool(model and model.get("ready")),
        "scope": scope,
        "examples": int((model or {}).get("examples") or 0),
        "pos": int((model or {}).get("pos") or 0),
        "neg": int((model or {}).get("neg") or 0),
        "probability": None,
        "delta": 0,
        "rule_verdict": base_verdict,
        "rule_score": base_score,
        "top_features": [],
        "note": (model or {}).get("note") or "Hold starts learning after you give phishing and legitimate feedback on cases.",
    }
    if report.get("own_mail"):
        info["note"] = "Hold's own mail is never changed by the learned model."
        report["ml"] = info
        return report
    if not model or not model.get("ready"):
        report["ml"] = info
        return report

    features = extract_features(report)
    probability = predict(model, features)
    if probability is None:
        report["ml"] = info
        return report
    info["probability"] = round(probability, 4)
    info["top_features"] = top_contributors(model, features, 1 if probability >= 0.5 else 0, 3)

    if probability >= 0.85:
        # A model with a short feedback history must not invent a warning from
        # zero evidence. It can raise a borderline case, or act when very sure.
        if base_score >= 10 or probability >= 0.98:
            delta = min(MAX_DELTA, int(round((probability - 0.5) * 24)))
        else:
            delta = 0
            info["note"] = "The model leaned phishing, but the rule score was very low. Hold kept the rule verdict until the model has more feedback."
    elif probability <= 0.18:
        delta = -min(MAX_NEGATIVE_DELTA, int(round((0.5 - probability) * 20)))
    else:
        delta = 0

    findings = report.get("findings") or []
    has_high = any(item.get("severity") == "high" for item in findings)
    if delta < 0 and has_high:
        delta = 0
        info["note"] = "The model leaned legitimate, but a high-risk rule finding still applies, so the score was not lowered."
    new_score = max(0, min(120, base_score + delta))
    new_verdict = _recompute_verdict(new_score, has_high)
    info["delta"] = int(delta)
    info["score"] = new_score
    info["verdict"] = new_verdict

    if delta != 0 or new_verdict != base_verdict:
        report["score"] = new_score
        report["verdict"] = new_verdict
        info["applied"] = True
        if new_verdict != base_verdict:
            if new_verdict == "HOLD":
                report["headline"] = "Stop. A learned fraud pattern matches this message."
                report["summary"] = [
                    "Hold's learned model matched patterns from feedback in this workspace.",
                    "Do not pay, click or reply until you confirm the sender by phone.",
                ] + [s for s in report.get("summary", []) if "red flag" not in s.lower() and "warning" not in s.lower()][:1]
            elif new_verdict == "CHECK":
                report["headline"] = "Be careful. A learned pattern needs a check."
                report["summary"] = [
                    "Hold's learned model flagged a pattern from feedback in this workspace. Confirm the sender by phone before you act."
                ] + [s for s in report.get("summary", []) if "red flag" not in s.lower()][:1]
            else:
                report["headline"] = "No red flags found."
                report["summary"] = [
                    "The learned model matched legitimate patterns from feedback in this workspace.",
                    "Only the score was lowered. No rule finding was removed.",
                ]
        if delta > 0:
            report["summary"].append("Learned pattern signal added %d point%s. It did not remove any rule finding." % (delta, "" if abs(delta) == 1 else "s"))
        elif delta < 0:
            report["summary"].append("Learned pattern signal lowered the score by %d point%s. No rule finding was removed." % (abs(delta), "" if abs(delta) == 1 else "s"))
    report["ml"] = info
    return report


def model_summary(model: dict | None) -> dict:
    model = model or {}
    return {
        "version": model.get("version", FEATURE_VERSION),
        "examples": int(model.get("examples") or 0),
        "pos": int(model.get("pos") or 0),
        "neg": int(model.get("neg") or 0),
        "ready": bool(model.get("ready")),
        "trained_at": model.get("trained_at", ""),
        "train_accuracy": model.get("train_accuracy"),
        "note": model.get("note", ""),
    }

"""Look for style cues that often appear in AI-written messages.

This is a style check, not proof. Many people write in this style and many
AI tools can write in a plain style. Hold shows the cues and does not use them
to accuse the sender by themselves.
"""
from __future__ import annotations

import re

AI_PHRASES = (
    "as an ai", "i hope this email finds you well", "i hope this message finds you well",
    "i wanted to reach out", "i wanted to follow up", "delve into", "delve into the",
    "it is important to note", "it is worth noting", "in today's fast-paced",
    "in today's digital", "navigate the complexities", "tapestry of", "testament to",
    "seamless experience", "seamless integration", "unlock the full potential",
    "elevate your", "leverage the power", "cutting-edge solution", "game-changer",
    "comprehensive solution", "streamline your", "empower you to", "foster a",
    "furthermore,", "moreover,", "in conclusion,", "please do not hesitate",
    "please don't hesitate", "thank you for your time and consideration",
    "i appreciate your prompt attention", "rest assured", "at your earliest convenience",
    "kindly note that", "it would be my pleasure", "i am reaching out to",
    "we are excited to announce", "i look forward to hearing from you",
)


def detect_ai_style(text: str) -> dict:
    raw = (text or "").strip()
    low = raw.lower()
    signals: list[str] = []
    for p in AI_PHRASES:
        if p in low and p not in signals:
            signals.append(p)
    # Words that are common in polished AI text but rare in a short personal note.
    extra = re.findall(r"\b(delve|tapestry|testament|seamless|leverage|elevate|streamline|empower|foster|comprehensive|cutting-edge|furthermore|moreover)\b", low)
    for w in sorted(set(extra)):
        if w not in signals:
            signals.append(w)
    words = re.findall(r"[A-Za-z0-9']+", raw)
    score = len(signals)
    density = score / max(1, len(words) / 80.0)
    if len(words) < 8:
        level = "low"
    elif score >= 4 or (score >= 2 and density >= 1.4):
        level = "high"
    elif score >= 2 or (score == 1 and len(words) >= 35):
        level = "medium"
    else:
        level = "low"
    return {"level": level, "score": score, "signals": signals[:8], "words": len(words),
            "note": "Style cues only. This is not proof that AI wrote the message. A person can write this way and AI can write in a plain style."}

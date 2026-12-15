"""Check the words in an SMS or a call transcript for scam signs.

Hold cannot listen to a phone call or read a phone inbox. This checks text
that a person pastes or uploads from a call or message.
"""
from __future__ import annotations

import re

from .aidetect import detect_ai_style


def _f(code: str, severity: str, title: str, detail: str, advice: str) -> dict:
    return {"code": code, "severity": severity, "title": title, "detail": detail, "advice": advice}


def analyze_message(text: str, kind: str = "sms", phone: str = "") -> dict:
    raw = (text or "").strip()
    low = raw.lower()
    findings: list[dict] = []
    if not raw:
        return {"verdict": "CHECK", "score": 0, "findings": [_f("empty_message", "medium", "No message text was given", "Paste the SMS or the call transcript.", "Paste the words you received or heard.")], "ai_style": detect_ai_style("")}
    # Requests for a code, PIN or password. Warning text such as "Do not share this code" is not a request.
    ask = r"(share|send|tell|give|read|enter|forward|confirm|provide|type)"
    secret = r"(otp|o\.t\.p|one[- ]time (code|password)|verification code|security code|4[- ]digit|6[- ]digit|pin|password|passcode|card number|cvv|last (four|4) digits of (your|the) card|(four|six|4|6) digits|digits sent to your phone|numbers sent to your phone|code (we|i) sent)"
    direct = re.search(ask + r".{0,35}\b(code|otp|pin|password|passcode|verification code|security code|cvv|card number|digits|numbers|" + secret + r")", low)
    reverse = re.search(r"\b(otp|code|pin|password|passcode|verification code|security code|cvv)\b.{0,35}\b(send|share|tell|give|read|forward)\b.{0,15}\b(me|us|here)\b", low)
    warning = re.search(r"\b(do not|don't|never|not)\b.{0,25}\b(share|send|tell|give|read|forward|disclose|reveal)\b.{0,40}\b(code|otp|pin|password|passcode|digits|numbers)\b", low)
    if (direct and not warning) or (reverse and not warning):
        findings.append(_f("asks_for_secret", "high", "Someone asks for a code, PIN or password",
                           "A real bank or service does not ask you to share a one-time code, PIN or password.",
                           "Do not share it. End the call or message. Call the number on your bank card or the app."))
    if re.search(r"(last (four|4) digits of (your|the) card|\bcvv\b|card number|card pin)", low) and re.search(r"(give|tell|send|share|read|confirm|provide|type)", low):
        if not any(f["code"] == "asks_for_secret" for f in findings):
            findings.append(_f("asks_for_secret", "high", "Someone asks for your card details",
                               "A caller or sender should not ask for your full card number, CVV or card PIN.",
                               "Do not give card details. End the call and use your bank app or the number on your card."))
    if re.search(r"(install|download|open|use).{0,45}(anydesk|teamviewer|quicksupport|quick support|rustdesk|remote (access|desktop)|screen share)|(anydesk|teamviewer|quicksupport|rustdesk).{0,45}(install|download|code|connect|access)|(allow|let) me (to )?(connect|access).{0,30}(phone|computer|account)", low):
        findings.append(_f("remote_access", "high", "Someone asks you to install or allow a remote control app",
                           "Scammers use remote control apps to take money from your phone or computer.",
                           "Do not install anything or allow access. End the call and call your bank on its official number."))
    if re.search(r"(send|transfer|pay|move).{0,40}(money|funds|deposit|balance|fee|tax|clearance)", low) and re.search(r"(now|immediately|today|urgent|account (will be|is) (blocked|closed|suspended)|avoid|before)", low):
        findings.append(_f("urgent_payment", "high", "Someone pushes you to move money now",
                           "Urgency and a demand to transfer money are common scam signs.",
                           "Stop. Do not transfer money from a call or SMS. Confirm with your bank on its official number."))
    if re.search(r"(gift card|itunes card|google play card|steam card|amazon card)", low) and re.search(r"(buy|send|give|share|code)", low):
        findings.append(_f("gift_card", "high", "Someone asks for a gift card or gift card code",
                           "No bank, court, employer or tax office asks for payment by gift card.",
                           "Do not buy or send the card code. Keep the message as evidence."))
    if re.search(r"(crypto|bitcoin|usdt|wallet|binance|trust wallet).{0,50}(send|transfer|invest|deposit|pay)|(send|transfer|invest|deposit|pay).{0,50}(crypto|bitcoin|usdt|wallet)", low) and re.search(r"(profit|return|guaranteed|urgent|now|double|investment)", low):
        findings.append(_f("crypto_promise", "high", "Someone promises profit and asks for crypto",
                           "Guaranteed returns and crypto transfer requests are common investment scam signs.",
                           "Do not send money or crypto. Check the company on a regulator register first."))
    if re.search(r"(safe account|safe custody account|bank officer|bank agent|account officer|fraud team|account will be (blocked|closed|suspended)|sim will be (blocked|deactivated)|line will be blocked)", low):
        findings.append(_f("bank_impersonation", "medium", "The message pretends to be your bank or phone company",
                           "Scammers copy bank and network warnings and then ask for a code or a transfer.",
                           "Do not use the number or link in this message. Open your bank or network app yourself."))
    if re.search(r"(new number|changed my number|this is my new|my phone is damaged|please save this number)", low):
        findings.append(_f("new_number", "medium", "Someone says they have a new number",
                           "A stolen contact or fake account often starts with a new number.",
                           "Call the person on the number you already have, not the new one."))
    prize = re.search(r"(you have won|you won|lottery|prize|claim your|congratulations.{0,30}(won|selected)|package is waiting|package for you)", low)
    if prize:
        findings.append(_f("prize_bait", "medium", "The message says you won a prize or have a package",
                           "Fake prizes and parcels ask for a fee or your card details.",
                           "Do not pay a fee or give card details. Check with the company yourself."))
        if re.search(r"(pay|payment|fee|charge|tax|clearance|deposit|delivery fee|card details|bank details).{0,40}(claim|prize|package|parcel|delivery|release)|(claim|prize|package|parcel|delivery|release).{0,40}(pay|payment|fee|charge|tax|clearance|deposit|delivery fee)", low):
            findings.append(_f("advance_fee", "high", "Someone asks you to pay a fee to get a prize or parcel",
                               "A real prize or parcel does not need a payment before you receive it.",
                               "Do not pay. Do not give card or bank details. Check with the company yourself."))
    if re.search(r"(invest|investment|trading|forex|binary option).{0,50}(guaranteed|profit|return|double|huge|risk[- ]free)", low):
        findings.append(_f("investment", "medium", "The message promises easy investment profit",
                           "High or guaranteed returns are a common scam sign.",
                           "Do not invest from a message. Check the company on a regulator register."))
    links = re.findall(r"https?://[^\s<>\"')]+", raw, re.I)
    short = [u for u in links if re.search(r"https?://(bit\.ly|tinyurl\.com|t\.co|goo\.gl|ow\.ly|rb\.gy|shorturl\.at|s\.id|cutt\.ly)/", u, re.I)]
    if short:
        findings.append(_f("short_link", "medium", "The message has a shortened link",
                           "A shortened link hides the real site. Hold cannot see where it goes until it is opened.",
                           "Do not open the link. Open the company app or type its address yourself."))
    if re.search(r"(call (this|the) number|call us on|call me on|call back on|dial)", low) and re.search(r"(bank|account|blocked|urgent|fraud|support|refund|transfer)", low):
        findings.append(_f("call_back", "medium", "The message asks you to call a number in it",
                           "The number in a scam message can lead to a fake support desk.",
                           "Do not call the number in the message. Call the number on your bank card or the official app."))
    ai = detect_ai_style(raw)
    sev_weight = {"high": 40, "medium": 15, "low": 5}
    score = sum(sev_weight.get(f["severity"], 0) for f in findings)
    verdict = "HOLD" if any(f["severity"] == "high" for f in findings) else ("CHECK" if findings else "OK")
    return {"verdict": verdict, "score": score, "kind": (kind or "sms").lower(), "phone": phone[:40],
            "findings": findings, "links": links[:10], "ai_style": ai,
            "caller_note": "Hold cannot check who is calling or reading a call. A phone number can be faked. Use the number on your bank card or the company app." if (kind or "").lower() == "call" or phone else ""}

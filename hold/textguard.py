"""Check the words in an SMS or a call transcript for scam signs.

Hold cannot listen to a phone call or read a phone inbox. This checks text
that a person pastes or uploads from a call or message.
"""
from __future__ import annotations

import re

from .aidetect import detect_ai_style
from .domains import host_from_url


_BANK_LINKS = (
    ("Central Bank of Nigeria", ("cbn.gov.ng",), r"\bcentral bank of nigeria\b|\bcbn\b"),
    ("Guaranty Trust", ("gtbank.com", "gtb.africa"), r"\bgtbank\b|\bguaranty trust\b"),
    ("United Bank for Africa", ("ubagroup.com", "ubaafricagroup.com"), r"\bunited bank for africa\b|\buba\b"),
    ("Access Bank", ("accessbankplc.com", "accessbank.com"), r"\baccess bank\b"),
    ("Zenith Bank", ("zenithbank.com",), r"\bzenith bank\b"),
    ("First Bank", ("firstbanknigeria.com",), r"\bfirst bank\b"),
    ("Fidelity Bank", ("fidelitybank.ng",), r"\bfidelity bank\b"),
    ("FCMB", ("fcmb.com",), r"\bfcmb\b|\bfirst city monument bank\b"),
    ("Sterling Bank", ("sterling.ng",), r"\bsterling bank\b"),
    ("Wema Bank", ("wemabank.com",), r"\bwema bank\b|\balat by wema\b"),
    ("Union Bank", ("unionbankng.com",), r"\bunion bank\b"),
    ("Stanbic IBTC", ("stanbicibtc.com",), r"\bstanbic\b"),
    ("Ecobank", ("ecobank.com",), r"\becobank\b"),
    ("Polaris Bank", ("polarisbanklimited.com",), r"\bpolaris bank\b"),
    ("Providus Bank", ("providusbank.com",), r"\bprovidus bank\b"),
    ("Keystone Bank", ("keystonebankng.com",), r"\bkeystone bank\b"),
    ("Unity Bank", ("unitybankng.com",), r"\bunity bank\b"),
    ("Jaiz Bank", ("jaizbankplc.com",), r"\bjaiz bank\b"),
    ("Kuda", ("kuda.com",), r"\bkuda\b"),
    ("OPay", ("opayweb.com", "opay.com"), r"\bopay\b"),
    ("PalmPay", ("palmpay.com",), r"\bpalmpay\b"),
    ("Moniepoint", ("moniepoint.com",), r"\bmoniepoint\b"),
    ("Carbon", ("carbon.ng",), r"\bcarbon\b"),
    ("FairMoney", ("fairmoney.ng", "fairmoney.com"), r"\bfairmoney\b"),
    ("Paystack", ("paystack.com",), r"\bpaystack\b"),
    ("Flutterwave", ("flutterwave.com",), r"\bflutterwave\b"),
)

_ALL_BANK_DOMAINS = tuple(d for _, domains, _ in _BANK_LINKS for d in domains)


def _domain_ok(domain: str, allowed) -> bool:
    d = (domain or "").lower().strip(".")
    return any(d == a or d.endswith("." + a) for a in allowed)


def _bank_from_text(low: str):
    for name, domains, pat in _BANK_LINKS:
        if re.search(pat, low):
            return name, domains
    return "", ()


def _f(code: str, severity: str, title: str, detail: str, advice: str) -> dict:
    return {"code": code, "severity": severity, "title": title, "detail": detail, "advice": advice}


def analyze_message(text: str, kind: str = "sms", phone: str = "") -> dict:
    raw = (text or "").strip()
    low = raw.lower()
    findings: list[dict] = []
    if not raw:
        return {"verdict": "CHECK", "score": 0, "findings": [_f("empty_message", "medium", "No message text was given", "Paste the SMS or the call transcript.", "Paste the words you received or heard.")], "ai_style": detect_ai_style("")}
    # Requests for a code, PIN or password. Warning text such as "Do not share this code" is not a request.
    ask = r"(?:share|send|tell|give|read|enter|forward|confirm|provide|type|verify|validate|re-?enter|text|reply with)"
    secret = r"(?:otp|o\.t\.p|one[- ]time (?:code|password)|verification code|security code|[46][- ]digit(?: code| pin)?|pin|password|passcode|card number|cvv|last (?:four|4) digits of (?:your|the) card|(?:four|six|4|6) digits|digits sent to your phone|numbers sent to your phone|code (?:we|i) sent|code)"
    direct = re.search(r"\b" + ask + r"\b.{0,35}\b" + secret + r"\b", low)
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
    if re.search(r"\b(send|transfer|pay|move)\b.{0,40}\b(money|funds|deposit|balance|fee|tax|clearance)\b", low) and re.search(r"\b(now|immediately|today|urgent|avoid|before)\b|account (will be|is|has been) (blocked|closed|suspended|locked|restricted)", low):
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
    if re.search(r"(safe account|safe custody account|bank officer|bank agent|account officer|fraud team|account (will be|is|has been|was) (blocked|closed|suspended|locked|restricted|deactivated|disabled)|(card|sim|line|profile) (will be|is|has been|was) (blocked|closed|suspended|locked|deactivated|disabled)|(unusual|suspicious|fraudulent|unauthori[sz]ed) (activity|login|transaction|charge|debit|transfer))", low):
        findings.append(_f("bank_impersonation", "medium", "The message pretends to be your bank or phone company",
                           "Scammers copy bank and network warnings and then ask for a code or a transfer.",
                           "Do not use the number or link in this message. Open your bank or network app yourself."))
    if re.search(r"(new number|changed my number|this is my new|my phone is damaged|please save this number)", low) and re.search(r"\b(transfer|money|urgent|asap|loan|pay|bank|account|whatsapp)\b", low):
        findings.append(_f("new_number", "medium", "Someone says they have a new number",
                           "A stolen contact or fake account often starts with a new number.",
                           "Call the person on the number you already have, not the new one."))
    prize = re.search(
        r"(?:\byou\s+(?:have\s+)?won\b(?!['’]?t\b)|\byou['’]?ve\s+won\b|\bwinner\b|\blottery\b|\bprize\b|\bclaim your\b|"
        r"\bcongratulations?\b[\s!,.].{0,30}\b(?:won|selected|winner|prize)\b|"
        r"\b(?:selected|awarded|entitled)\b.{0,40}\b(?:receive|prize|award|free|cash|trip|holiday|ticket|pass|gift|points)\b|"
        r"\b(?:win|wins)\b.{0,30}\b(?:cash|£|\$|€|trip|holiday|tickets?|tkts|car|phone|voucher|prize|pass|ringtone)\b|"
        r"\b(?:bonus points|unredeemed|voucher)\b.{0,40}\b(?:claim|redeem|collect|call|txt|text)\b|"
        r"\bpackage is waiting\b|\bpackage for you\b)", low)
    if prize:
        findings.append(_f("prize_bait", "medium", "The message says you won a prize or have a package",
                           "Fake prizes and parcels ask for a fee or your card details.",
                           "Do not pay a fee or give card details. Check with the company yourself."))
        if re.search(r"(pay|payment|fee|charge|tax|clearance|deposit|delivery fee|card details|bank details).{0,40}(claim|prize|package|parcel|delivery|release)|(claim|prize|package|parcel|delivery|release).{0,40}(pay|payment|fee|charge|tax|clearance|deposit|delivery fee)", low):
            findings.append(_f("advance_fee", "high", "Someone asks you to pay a fee to get a prize or parcel",
                               "A real prize or parcel does not need a payment before you receive it.",
                               "Do not pay. Do not give card or bank details. Check with the company yourself."))
    if re.search(r"\b(?:txt|text|send|reply)\b.{0,25}\b(?:\d{5}|0\d{9,11})\b", low) or re.search(r"\b(?:call|dial)\b.{0,20}\b(?:090\d{8}|0871\d{6,7}|0844\d{6,8})\b", low):
        if not any(f["code"] in ("prize_bait", "advance_fee") for f in findings) or re.search(r"\b(?:txt|text|reply)\b.{0,25}\b\d{5}\b", low):
            findings.append(_f("premium_shortcode", "medium", "The message asks you to text or call a short number",
                               "Short numbers and premium call lines can charge you for each message or minute and sign you up to unwanted services.",
                               "Do not reply or call. Check the offer on the company's official website or app."))
    if re.search(r"(?:(?:cost|charge|charged|billed|subscription).{0,35}(?:\d+\s?p\b|£\s?\d|\$\s?\d|€\s?\d|\b(?:GBP|NGN|USD|EUR)\s?\d+|\d+\s?(?:pounds?|naira|usd|dollars?)\b)|\d+\s?p\s?(?:/|per\s?)(?:day|wk|week|text|msg))", low):
        findings.append(_f("paid_text_service", "medium", "The message talks about a paid text service",
                           "Some messages sign you up to a daily or weekly charge when you reply or open a link.",
                           "Do not reply. Check your phone bill or network app for subscriptions and cancel them."))
    if re.search(r"\b(?:loan|credit)\b.{0,45}(?:£|\$|₦|\b(?:NGN|GBP|USD)\b|\bnaira\b|\d{3,})|(?:£|\$|₦|\b(?:NGN|GBP|USD)\b|\bnaira\b|\d{3,}).{0,45}\b(?:loan|credit)\b", low) and re.search(r"(instant|quick|fast|any purpose|no collateral|refused|approved|apply|welcome|available|low interest|repay)", low):
        findings.append(_f("loan_offer", "medium", "The message offers a quick loan",
                           "Unlicensed lenders advertise fast loans by SMS and charge hidden fees or take your details.",
                           "Check the lender on the central bank register before you apply. Do not pay an upfront fee."))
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
    if links:
        hosts = [host_from_url(u) for u in links]
        bank, official = _bank_from_text(low)
        if bank:
            bad_hosts = []
            for host in hosts:
                if host and not _domain_ok(host, official):
                    if host not in bad_hosts:
                        bad_hosts.append(host)
            if bad_hosts:
                findings.append(_f("brand_link_mismatch", "high", "The message names %s but the link opens another site" % bank,
                                   "The link goes to %s. That is not an official %s address." % (bad_hosts[0], bank),
                                   "Do not open the link. Open the %s app or type its official address yourself." % bank))
        elif re.search(r"\b(bank|account|card|wallet|transfer)\b", low) and re.search(r"(blocked|locked|suspended|verify|validate|login|log in|sign in|password|pin|otp|restore|reactivate|update|refund)", low):
            bad_hosts = []
            for host in hosts:
                if host and not _domain_ok(host, _ALL_BANK_DOMAINS) and not host.endswith(("paystack.com", "flutterwave.com")):
                    if host not in bad_hosts:
                        bad_hosts.append(host)
            if bad_hosts:
                findings.append(_f("unknown_bank_link", "high", "The message links to a site that is not a known bank address",
                                   "The link goes to %s. Hold does not recognise it as an official bank or payment site." % bad_hosts[0],
                                   "Do not open the link. Open your bank app or type the address from your card yourself."))
    if re.search(r"(call (this|the) number|call us on|call me on|call back on|dial)", low) and re.search(r"(bank|account|blocked|urgent|fraud|support|refund|transfer)", low):
        findings.append(_f("call_back", "medium", "The message asks you to call a number in it",
                           "The number in a scam message can lead to a fake support desk.",
                           "Do not call the number in the message. Call the number on your bank card or the official app."))
    ai = detect_ai_style(raw)
    sev_weight = {"high": 40, "medium": 15, "low": 5}
    score = sum(sev_weight.get(f["severity"], 0) for f in findings)
    verdict = "HOLD" if any(f["severity"] == "high" for f in findings) else ("CHECK" if findings else "OK")
    result = {"verdict": verdict, "score": score, "kind": (kind or "sms").lower(), "phone": phone[:40],
              "findings": findings, "links": links[:10], "ai_style": ai,
              "caller_note": "Hold cannot check who is calling or reading a call. A phone number can be faked. Use the number on your bank card or the company app." if (kind or "").lower() == "call" or phone else ""}
    from . import ai_text
    return ai_text.apply_message(result, raw, kind or "sms")

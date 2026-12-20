"""Run every check on one email and return a verdict with the reasons."""
from __future__ import annotations

import re
from urllib.parse import parse_qs, unquote, urlsplit

from . import config
from .dnsauth import auth_results_summary, check_dkim, check_dmarc, check_spf
from .domains import registrable_domain, same_org, sld
from .emlparse import parse_email
from .evidence import now_iso
from .lookalike import bank_name_in, compare_domains, is_free_mail, rdap_info
from .mimicry import (brand_claim_mismatch, brand_domain_imitation, doc_platform, domain_matches,
                      invite_service, inviter_address, is_invite_context, link_action,
                      link_brand_mismatch, random_workspace, risky_inviter)
from .aidetect import detect_ai_style
from .filescan import extract_passwords, scan_attachment
from .iploc import lookup_ip
from .linkscan import _default_fetch, inspect_link
from .qr import decode_qr_images, decode_remote_qr_images, summarize_qr
from .payments import (
    find_accounts,
    find_amounts,
    find_change_words,
    find_generic_greeting,
    find_payment_words,
    find_urgency,
)

SEVERITY_WEIGHT = {"high": 40, "medium": 15, "low": 5}

RISKY_EXT = (".exe", ".scr", ".bat", ".cmd", ".js", ".jse", ".vbs", ".ps1", ".lnk", ".hta", ".zip", ".rar", ".7z", ".html", ".htm")
DANGEROUS_LINK_EXT = (".exe", ".scr", ".bat", ".cmd", ".js", ".jse", ".vbs", ".ps1", ".lnk", ".hta", ".iso", ".img", ".msi", ".jar", ".docm", ".xlsm", ".html", ".htm")



# Common platforms that legitimate senders link to for help, apps, social pages and
# file sharing. A link to one of these is not a domain mismatch by itself.
_FILE_HOST_DOMAINS = (
    "backblazeb2.com", "b2cdn.com", "amazonaws.com", "digitaloceanspaces.com",
    "storage.googleapis.com", "blob.core.windows.net", "r2.dev", "firebasestorage.googleapis.com",
    "supabase.co", "transfer.sh", "file.io", "sendspace.com", "mediafire.com", "mega.nz", "4shared.com",
)

_FILE_EXTS = (".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".zip", ".rar", ".7z", ".exe",
              ".scr", ".js", ".vbs", ".bat", ".cmd", ".html", ".htm", ".iso", ".img", ".msi", ".jar", ".docm", ".xlsm")


def _is_file_host(domain: str) -> bool:
    d = (domain or "").lower().strip(".")
    return any(d == b or d.endswith("." + b) for b in _FILE_HOST_DOMAINS)


def _url_file_ext(url: str) -> str:
    path = re.sub(r"[?#].*$", "", url or "").lower()
    name = path.rsplit("/", 1)[-1]
    for ext in _FILE_EXTS:
        if name.endswith(ext):
            return ext
    return ""


def _text_file_ext(text: str) -> str:
    t = (text or "").lower().strip()
    for ext in _FILE_EXTS:
        if t.endswith(ext):
            return ext
    return ""


_BENIGN_LINK_DOMAINS = (
    "google.com", "googleusercontent.com", "gstatic.com", "youtube.com", "youtu.be",
    "apple.com", "microsoft.com", "live.com", "office.com", "linkedin.com",
    "facebook.com", "fb.com", "instagram.com", "twitter.com", "x.com", "whatsapp.com", "wa.me",
    "messenger.com", "m.me",
    "github.com", "githubusercontent.com", "zoom.us", "dropbox.com", "box.com",
    "adobe.com", "paypal.com", "stripe.com", "paystack.com", "flutterwave.com",
    "mailchimp.com", "brevo.com", "brevo.net", "tsp1-brevo.net", "tsp2-brevo.net",
    "sendibt.com", "sendibt2.com", "sendibt3.com", "sendibtr.com", "sibmail.com",
    "sendinblue.com", "mailinblue.com", "sibforms.com", "mailin.fr", "sender-sib.com", "sendgrid.net", "w3.org",
    "docusign.com", "docusign.net", "adobesign.com", "hellosign.com", "hubspot.com",
    "sharepoint.com", "icloud.com", "egnyte.com", "sharefile.com", "salesforce.com",
    "calendly.com", "notion.so", "slack.com", "slackhq.com", "amazon.com",
)


def _benign_link_domain(domain: str) -> bool:
    d = (domain or "").lower().strip(".")
    return any(d == b or d.endswith("." + b) for b in _BENIGN_LINK_DOMAINS)


# App deep-link services used by real brands. They are accepted only for
# authenticated bulk mail. Other links to them are still checked.
_DEEP_LINK_DOMAINS = ("onelink.me", "app.link", "branch.io")


def _deep_link_domain(domain: str) -> bool:
    d = (domain or "").lower().strip(".")
    return any(d == b or d.endswith("." + b) for b in _DEEP_LINK_DOMAINS)


_TRACKING_LINK_HOSTS = ("bentonow.com", "sentbybento.com")


def _is_tracking_host(domain: str) -> bool:
    d = (domain or "").lower().strip(".")
    return any(d == b or d.endswith("." + b) for b in _TRACKING_LINK_HOSTS)


def _redirect_target(url: str) -> str:
    """Return the target host behind a known tracking wrapper, if present."""
    try:
        query = parse_qs(urlsplit(url or "").query)
    except Exception:
        return ""
    for key in ("url", "u", "redirect", "redirect_url", "target", "dest", "destination", "link"):
        for value in query.get(key, []):
            value = unquote(value or "").strip()
            if not value.startswith(("http://", "https://")):
                continue
            try:
                host = (urlsplit(value).hostname or "").lower().strip(".")
            except Exception:
                host = ""
            if host:
                return host
    return ""


def _is_unsubscribe_link(url: str, text: str) -> bool:
    try:
        parts = urlsplit(url or "")
        path = (parts.path or "").lower()
        query = (parts.query or "").lower()
    except Exception:
        path = ""
        query = ""
    low_text = (text or "").lower()
    return any(w in low_text for w in ("unsubscribe", "email preferences", "manage subscription")) or "unsubscribe" in path or "unsubscribe" in query


_CRED_WARNING_BEFORE = re.compile(
    r"(?:never|do not|don't|dont|will not|won't|cannot|can't|does not|doesn't|no one|nobody|"
    r"not\s+(?:ask|share|send|provide|enter|click|need|require))[^.!?\n]{0,60}$"
)


def _actionable_cred_hits(text: str, phrases: list[str]) -> list[str]:
    """Return credential phrases that are not inside a warning sentence."""
    hits = []
    for phrase in phrases:
        for m in re.finditer(re.escape(phrase), text):
            before = text[max(0, m.start() - 220):m.start()]
            if _CRED_WARNING_BEFORE.search(before):
                continue
            hits.append(phrase)
            break
    return hits



def _invite_service(forwarded: dict):
    return invite_service(forwarded.get("from_name") or "", forwarded.get("from_domain") or "", "", "")


def _inviter_address(body: str) -> str:
    return inviter_address(body)


def _doc_platform(domain: str) -> str:
    return doc_platform(domain)


def _random_slack_workspace(links: list[dict]) -> str:
    return random_workspace(links)


def _finding(code: str, severity: str, title: str, detail: str, advice: str = "") -> dict:
    return {"code": code, "severity": severity, "title": title, "detail": detail, "advice": advice}


_BANK_BRANDS = {
    "gtbank": "GTBank", "uba": "UBA", "fcmb": "FCMB", "cbn": "CBN", "nibss": "NIBSS",
    "opay": "OPay", "palmpay": "PalmPay", "kuda": "Kuda", "moniepoint": "Moniepoint",
    "paystack": "Paystack", "flutterwave": "Flutterwave", "interswitch": "Interswitch",
    "fidelity bank": "Fidelity Bank", "access bank": "Access Bank", "zenith bank": "Zenith Bank",
    "first bank": "First Bank", "union bank": "Union Bank", "sterling bank": "Sterling Bank",
    "wema bank": "Wema Bank", "stanbic": "Stanbic", "polaris bank": "Polaris Bank",
    "ecobank": "Ecobank", "jaiz bank": "Jaiz Bank", "providus bank": "Providus Bank",
    "keystone bank": "Keystone Bank", "unity bank": "Unity Bank", "carbon": "Carbon",
    "fairmoney": "FairMoney", "united bank for africa": "United Bank for Africa",
    "guaranty trust": "Guaranty Trust", "central bank of nigeria": "Central Bank of Nigeria",
}


def _brand(name: str) -> str:
    return _BANK_BRANDS.get((name or "").lower(), (name or "").title())


def envelope_from_domain(addr: str) -> str:
    return (addr or "").rsplit("@", 1)[-1].lower() if "@" in (addr or "") else (addr or "(unknown)")


def analyze(raw: bytes, suppliers: list[dict] | None = None, own_domains: list[str] | None = None,
            online: bool = True, filename: str = "", password: str = "") -> dict:
    suppliers = suppliers or []
    own_domains = own_domains if own_domains is not None else list(config.OWN_DOMAINS)
    doc = parse_email(raw)
    forwarded = getattr(doc, "forwarded", {}) or {}
    claim_domain = (forwarded.get("from_domain") or doc.from_domain or "").lower()
    claimed_name = forwarded.get("from_name") or doc.from_name or ""
    findings: list[dict] = []

    if doc.from_parse_failed:
        findings.append(_finding("unreadable", "high", "This file is not a readable email",
                                 "Hold could not read the headers. Send the full email with all headers, not a forward.",
                                 "Download the original message with its headers and check again."))
        return _report(doc, findings, {}, {}, filename=filename, online=online)

    if not (doc.from_addr or doc.from_domain):
        findings.append(_finding("no_headers", "medium", "Hold could not read the sender from this paste",
                                 "The text has no From header. SPF, DKIM, DMARC and sender domain checks did not run. Hold checked the words, links and files only.",
                                 "Paste the full email with all headers, or upload the original .eml file, to check the real sender."))

    # Payment facts first; other checks use them.
    pw = find_payment_words(doc.subject, doc.body_text)
    change = find_change_words(doc.subject, doc.body_text)
    urgency = find_urgency(doc.subject, doc.body_text)
    amounts = find_amounts(doc.subject + "\n" + doc.body_text)
    accounts = find_accounts(doc.body_text)
    qr_codes = decode_qr_images(doc.images)
    remote_qr_note = ""
    if online and doc.remote_images:
        remote_codes, checked_remote = decode_remote_qr_images(doc.remote_images, _default_fetch)
        qr_codes.extend(remote_codes)
        if checked_remote:
            remote_qr_note = "Remote images checked: %d" % checked_remote
    qr_facts = summarize_qr(qr_codes)
    qr_payments = [q for q in qr_facts if q["kind"] == "payment"]
    qr_links = [q for q in qr_facts if q["kind"] == "link"]
    for q in qr_payments:
        if q.get("account") and len(q["account"]) == 10 and all(a["account"] != q["account"] for a in accounts):
            accounts.append({"account": q["account"], "bank": q.get("bank", ""), "context": "QR code payment: " + q.get("text", "")[:80]})
    text_all = (doc.from_name + " " + doc.subject + " " + doc.body_text + " " + " ".join(q.get("text", "") for q in qr_facts)).lower()
    is_payment = bool(pw or change or accounts or qr_payments)

    # Who claims to be sending this.
    matched_supplier = None
    claimed_supplier = None
    for s in suppliers:
        s_dom = (s.get("domain") or "").strip().lower()
        s_name = (s.get("name") or "").strip().lower()
        if s_dom and same_org(doc.from_domain, s_dom) and not is_free_mail(doc.from_domain):
            matched_supplier = s
            break
        if s_name and s_name in text_all and not (s_dom and same_org(doc.from_domain, s_dom)):
            claimed_supplier = s
    supplier = matched_supplier or None

    # Email authentication.
    envelope_from = doc.return_path or doc.from_addr
    if online:
        spf = check_spf(doc.sender_ip, envelope_from, doc.from_domain)
        dkim_res = check_dkim(raw, doc.dkim_headers)
        dmarc = check_dmarc(doc.from_domain, spf, dkim_res)
    else:
        spf = {"result": "skipped", "domain": "", "record": "", "detail": "network checks off", "checked_ip": doc.sender_ip}
        dkim_res = {"status": "skipped", "domain": "", "selector": "", "detail": "network checks off", "signatures": len(doc.dkim_headers)}
        dmarc = {"found": False, "policy": "", "pass": False, "detail": "network checks off", "aligned_spf": False, "aligned_dkim": False, "record": "", "domain": "", "rua": ""}
    domain_from = doc.from_domain or "(missing)"

    if spf["result"] in ("fail", "softfail"):
        findings.append(_finding("spf_fail", "medium", "The sending computer is not allowed to send for %s" % envelope_from_domain(envelope_from),
                                 "SPF says the mail server at %s is not on the list for %s." % (doc.sender_ip or "unknown IP", envelope_from_domain(envelope_from)),
                                 "Treat the sender address as forged until another route confirms it."))
    elif spf["result"] == "none":
        findings.append(_finding("spf_none", "low", "The sender domain has no SPF record",
                                 "%s does not publish an SPF record, so its name can be used by anyone." % domain_from,
                                 "Ask the real domain owner to add SPF."))
    elif spf["result"] in ("permerror", "temperror"):
        findings.append(_finding("spf_error", "low", "SPF could not be checked",
                                 spf.get("detail", ""), "Try the check again later."))

    if dkim_res["status"] == "fail":
        findings.append(_finding("dkim_fail", "medium", "The DKIM signature is broken",
                                 dkim_res.get("detail", "") + (" for d=%s" % dkim_res.get("domain") if dkim_res.get("domain") else ""),
                                 "The message may have been changed on the way. Do not act on its instructions."))
    elif dkim_res["status"] == "expired":
        findings.append(_finding("dkim_expired", "low", "The DKIM signature is old and expired",
                                 "Signed by d=%s. " % dkim_res.get("domain", "") + dkim_res.get("detail", ""),
                                 "Not proof of forgery by itself. Weigh it with the other checks."))
    elif dkim_res["status"] == "none":
        findings.append(_finding("dkim_none", "low", "The email is not signed",
                                 "There is no DKIM signature, so the receiver cannot prove the message came from this domain.",
                                 "Treat the sender domain as weak."))

    if dmarc.get("found") and not dmarc.get("pass"):
        sev = "high" if dmarc.get("policy") in ("reject", "quarantine") else "medium"
        findings.append(_finding("dmarc_fail", sev, "DMARC failed",
                                 "The From domain is %s and its published policy is p=%s. %s" % (domain_from, dmarc.get("policy") or "none", dmarc.get("detail", "")),
                                 "The From address is likely spoofed."))
    elif not dmarc.get("found") and online:
        findings.append(_finding("dmarc_none", "medium", "The sender domain has no DMARC record",
                                 "%s does not tell mail servers what to do with forged mail, so anyone can send email as this domain." % domain_from,
                                 "Ask the domain owner to publish DMARC. For this email, do not trust the sender name."))

    # Header mismatches.
    if doc.reply_to_addr and not same_org(doc.reply_to_domain, doc.from_domain):
        findings.append(_finding("reply_to_mismatch", "medium", "Replies go to a different domain",
                                 "From: %s. Reply-To: %s." % (doc.from_addr or domain_from, doc.reply_to_addr),
                                 "Never reply to this email. Write to the person on the address you already use."))
    elif doc.reply_to_addr and doc.reply_to_addr != doc.from_addr and doc.reply_to_domain == doc.from_domain:
        sev = "medium" if (is_payment and change) else "low"
        findings.append(_finding("reply_to_diff_addr", sev, "Reply-To is a different mailbox on the same domain",
                                 "From: %s. Reply-To: %s." % (doc.from_addr, doc.reply_to_addr),
                                 "Check the mailbox name before you reply. If bank details changed, call the sender."))

    auth_all_pass = spf["result"] == "pass" and dkim_res["status"] == "pass" and bool(dmarc.get("pass"))
    if doc.return_path_domain and doc.from_domain and not same_org(doc.return_path_domain, doc.from_domain) and not auth_all_pass:
        findings.append(_finding("return_path_mismatch", "low", "The hidden sender is not the same as the From address",
                                 "Return-Path: %s. From: %s." % (doc.return_path, doc.from_addr),
                                 "Common for mailing lists. Note it and judge with other checks."))

    if doc.from_name and "@" in doc.from_name and not same_org(doc.from_name.split("@")[-1], doc.from_domain):
        findings.append(_finding("name_holds_email", "medium", "The display name shows a different email address",
                                 "Display name: %s. Real address: %s." % (doc.from_name, doc.from_addr),
                                 "Read the real address, not the display name."))

    # Domain age and familiarity.
    domain_info = {"from_domain": doc.from_domain, "free_mail": is_free_mail(doc.from_domain), "age_days": None,
                   "created": "", "registrar": "", "rdap_error": "", "lookalikes": []}
    if online and doc.from_domain and not domain_info["free_mail"] and "@" in doc.from_addr:
        info = rdap_info(doc.from_domain)
        domain_info.update({"age_days": info.get("age_days"), "created": info.get("created", ""),
                            "registrar": info.get("registrar", ""), "rdap_error": info.get("error", "")})
        age = info.get("age_days")
        if info.get("ok") and age is not None:
            if age < 30:
                findings.append(_finding("new_domain", "high", "The sender domain is very new",
                                         "%s was registered on %s, about %d days ago." % (registrable_domain(doc.from_domain), (info.get("created") or "")[:10], age),
                                         "Stop. Do not reply or pay. Call the person on the number you already have."))
            elif age < 180:
                findings.append(_finding("young_domain", "medium", "The sender domain is less than 6 months old",
                                         "%s was registered on %s, about %d days ago." % (registrable_domain(doc.from_domain), (info.get("created") or "")[:10], age),
                                         "Confirm the sender by phone before you act."))

    references = []
    for s in suppliers:
        if s.get("domain"):
            references.append((s.get("name") or s["domain"], s["domain"]))
    for d in own_domains:
        references.append(("your own domain", d))
    for label, ref in references:
        cmp = compare_domains(doc.from_domain, ref)
        if cmp["match"]:
            domain_info["lookalikes"].append({"reference": ref, "reference_name": label, "reasons": cmp["reasons"], "score": cmp["score"]})
            findings.append(_finding("lookalike_domain", "high", "The sender domain looks like %s" % label,
                                     "%s imitates %s. %s." % (registrable_domain(doc.from_domain), ref, "; ".join(cmp["reasons"])),
                                     "Do not reply or pay. Report the domain to the real company."))

    # Display name claims.
    bank_claims = bank_name_in(doc.from_name)
    bank_brand = ""
    for b in bank_claims:
        brand = _brand(b)
        if is_free_mail(doc.from_domain):
            findings.append(_finding("bank_name_free_mail", "high", "The display name says %s, but the email is a free mail account" % brand,
                                     "From: %s. %s does not write to customers from a free email account." % (doc.from_addr, brand),
                                     "Do not click, reply or pay. Open the %s app or call the number on your card." % brand))
            bank_brand = brand
            break
        if b.replace(" ", "") not in doc.from_domain and b not in doc.from_domain:
            findings.append(_finding("bank_name_mismatch", "high", "The display name says %s, but the domain is %s" % (brand, doc.from_domain),
                                     "From: %s. %s does not send from %s." % (doc.from_addr, brand, doc.from_domain),
                                     "Do not click, reply or pay. Open the %s app or call the number on your card." % brand))
            bank_brand = brand
            break

    # A known brand in the display name or domain can be copied even when it is
    # not a bank. These are common in document, delivery and sign-in lures.
    brand_claim = brand_claim_mismatch(claimed_name, claim_domain) if claimed_name and claim_domain else None
    if brand_claim and not bank_brand:
        brand, _ = brand_claim
        findings.append(_finding("brand_impersonation", "high",
                                 "The display name says %s, but the domain is %s" % (brand, claim_domain),
                                 "From: %s. %s does not send mail from %s." % (forwarded.get("from_addr") or doc.from_addr, brand, claim_domain),
                                 "Do not click, reply or pay. Open the %s app or type its address yourself." % brand))
        bank_brand = brand
    brand_dom = brand_domain_imitation(claim_domain) if claim_domain else None
    if brand_dom:
        brand, _, reason = brand_dom
        sev = "high" if (brand_claim or bank_brand) else "medium"
        findings.append(_finding("brand_domain_imitation", sev,
                                 "The sender domain copies the name %s" % brand,
                                 "%s %s. %s uses %s for mail." % (claim_domain, reason, brand, ", ".join(brand_dom[1][:3])),
                                 "Do not click, reply or pay. Open the %s app or type its address yourself." % brand))
        if not bank_brand:
            bank_brand = brand

    if claimed_supplier and not matched_supplier:
        findings.append(_finding("supplier_impersonation", "high", "This email claims to be from %s but did not come from their domain" % claimed_supplier.get("name", "a supplier"),
                                 "Sender domain %s. Saved supplier domain %s." % (doc.from_domain, claimed_supplier.get("domain") or "not saved"),
                                 "Call the supplier on the number you already have before you do anything."))
    if is_free_mail(doc.from_domain) and is_payment:
        findings.append(_finding("free_mail_payment", "medium", "A payment request came from a free email account",
                                 "%s is a free mail domain, not a company domain." % doc.from_domain,
                                 "A real company writes from its own domain. Confirm in writing before you pay."))

    # Bank details against what you already saved.
    bank_check = {"checked": False, "expected_account": "", "expected_bank": "", "accounts_in_email": [a["account"] for a in accounts], "match": None}
    if supplier and (supplier.get("account") or "").strip():
        bank_check["checked"] = True
        bank_check["expected_account"] = supplier["account"].strip()
        bank_check["expected_bank"] = supplier.get("bank", "")
        if accounts:
            got = [a["account"] for a in accounts]
            if all(a != bank_check["expected_account"] for a in got):
                bank_check["match"] = False
                findings.append(_finding("account_change", "high", "The account number is not the one you saved for %s" % supplier.get("name", "this supplier"),
                                         "Saved: %s. In this email: %s." % (bank_check["expected_account"], ", ".join(got)),
                                         "Hold the payment. Call the supplier on the number you already have."))
            else:
                bank_check["match"] = True
    if change and not (supplier and bank_check.get("match")):
        findings.append(_finding("account_change_request", "medium", "The email asks you to change bank details",
                                 "Words found: %s." % ", ".join(h["word"] for h in change[:4]),
                                 "Do not change any account because of an email. Confirm by phone."))

    # A real mailbox can be stolen. SPF, DKIM and DMARC still pass when the thief sends from it.
    if change and accounts and not (matched_supplier and bank_check.get("match") is True):
        if online and dmarc.get("pass"):
            findings.append(_finding("authenticated_bank_change", "high",
                                     "A real signed sender asked for a new bank account",
                                     "SPF, DKIM and DMARC passed for %s, so the mailbox may be real and stolen, or the supplier may be changing banks. The account in this email is %s." % (doc.from_domain, ", ".join(a["account"] for a in accounts[:3])),
                                     "Do not pay this account yet. Call the supplier on the number you already have and log the call."))

    # Compromised colleague mailbox or a different person at the same company.
    saved_contact = ((matched_supplier or {}).get("email") or "").strip().lower()
    if matched_supplier and saved_contact and doc.from_addr and doc.from_addr.lower() != saved_contact:
        findings.append(_finding("new_mailbox_same_domain", "medium" if is_payment else "low",
                                 "The sender mailbox is not the contact you saved for %s" % matched_supplier.get("name", "this supplier"),
                                 "Saved contact: %s. This email: %s. The domain is right but the person or mailbox is different." % (saved_contact, doc.from_addr),
                                 "Call the supplier on the number you already have before you pay or reply."))

    # Thread hijack: a stolen mailbox often replies inside an old conversation, or fakes the Re: prefix.
    subject_reply = bool(re.match(r"^\s*(re|fw|fwd|aw|sv)\s*:", doc.subject or "", re.I))
    if subject_reply and not doc.in_reply_to and not doc.references and is_payment:
        findings.append(_finding("thread_hijack_new", "medium", "The email says it is a reply but starts a new thread",
                                 "Subject starts with Re: or Fwd: but there is no In-Reply-To or References header.",
                                 "Do not trust the old thread label. Check the sender by phone."))
    refs_text = " ".join(x for x in [doc.in_reply_to, doc.references] if x)
    ref_domains = {d.lower().strip(".") for d in re.findall(r"@([A-Za-z0-9.-]+\.[A-Za-z]{2,})", refs_text)}
    bad_refs = sorted(d for d in ref_domains if doc.from_domain and not same_org(d, doc.from_domain))
    if bad_refs and is_payment:
        findings.append(_finding("thread_hijack_domain", "medium", "The earlier messages in this thread came from another domain",
                                 "The reply headers name %s, but this email came from %s." % (", ".join(bad_refs[:3]), doc.from_domain),
                                 "Treat the thread as broken. Call the supplier on the number you already save."))

    local_from = (doc.from_addr or "").split("@")[0].lower()
    is_bulk = bool(doc.list_unsubscribe or re.search(r"(newsletter|newsletters|marketing|digest|updates|notifications?|bulletin)", local_from))
    bulk_trusted = bool(auth_all_pass and is_bulk)

    # Links, including links hidden inside QR codes.
    links_out = []
    link_brand_hits = []
    for ln in doc.urls[:30]:
        dom = ln.domain
        target_dom = _redirect_target(ln.url) if _is_tracking_host(dom) else ""
        check_dom = target_dom or dom
        is_unsubscribe = _is_unsubscribe_link(ln.url, ln.text)
        same_brand = bool(bulk_trusted and claim_domain and sld(check_dom) and sld(check_dom) == sld(claim_domain))
        mismatch = bool(check_dom and claim_domain and not same_org(check_dom, claim_domain) and not _benign_link_domain(check_dom) and not (_deep_link_domain(check_dom) and bulk_trusted) and not same_brand and not is_unsubscribe)
        links_out.append({"url": ln.url[:300], "domain": dom, "target_domain": target_dom, "text": ln.text[:120], "mismatch": mismatch,
                          "source": "email", "url_ext": _url_file_ext(ln.url), "text_ext": _text_file_ext(ln.text),
                          "file_host": _is_file_host(dom)})
        bm = link_brand_mismatch(ln.text, dom)
        if bm:
            link_brand_hits.append((bm[0], dom, ln.text[:90], ln.url[:180]))
    for q in qr_links:
        dom = q.get("domain", "")
        mismatch = bool(dom and claim_domain and not same_org(dom, claim_domain) and not _benign_link_domain(dom))
        links_out.append({"url": q.get("url", "")[:300], "domain": dom, "text": "QR code in " + q.get("source", "image"),
                          "mismatch": mismatch, "source": "qr code", "url_ext": _url_file_ext(q.get("url", "")),
                          "text_ext": "", "file_host": _is_file_host(dom)})
    if qr_links and any(l["mismatch"] for l in links_out if l["source"] == "qr code"):
        bad_qr = sorted({l["domain"] for l in links_out if l["source"] == "qr code" and l["mismatch"]})
        findings.append(_finding("qr_link_mismatch", "medium", "A QR code opens a different domain",
                                 "The email says it is from %s but a QR code in it opens %s." % (claim_domain, ", ".join(bad_qr[:4])),
                                 "Do not scan the code. Open the site by typing its address yourself."))

    bad_links = [l for l in links_out if l["mismatch"]]
    # File checks look at every link outside the sender domain, including common
    # platforms. A fake PDF hosted on a normally safe site is still a fake PDF.
    external_links = [l for l in links_out if l["domain"] and claim_domain and not same_org(l["domain"], claim_domain)]
    flagged_urls = set()
    if external_links:
        for l in external_links:
            uext, text_ext = l["url_ext"], l["text_ext"]
            if text_ext and uext and text_ext != uext and (uext in RISKY_EXT or l["file_host"]):
                art = "an" if uext.lstrip(".")[:1].lower() in "aeiou" else "a"
                findings.append(_finding("file_link_mismatch", "high",
                                         "The link says it is a %s but downloads %s %s file" % (text_ext.lstrip(".").upper(), art, uext.lstrip(".").upper()),
                                         "The link text says %s, but the link goes to %s." % (l["text"] or text_ext, l["url"]),
                                         "Do not click or open the file. Keep the email as evidence and report it."))
                flagged_urls.add(l["url"])
                break
            if uext in DANGEROUS_LINK_EXT and not (uext in (".html", ".htm") and not l["file_host"]):
                findings.append(_finding("dangerous_link", "high", "The link downloads a file that can run code or open a web page",
                                         "The link opens %s (%s)." % (l["domain"], uext),
                                         "Do not click. Keep the email as evidence and report it."))
                flagged_urls.add(l["url"])
                break
            if l["file_host"] and (uext in DANGEROUS_LINK_EXT or not auth_all_pass):
                findings.append(_finding("file_host_link", "medium", "The link downloads a file from a file-sharing host",
                                         "The email says it is from %s but the file link opens %s." % (claim_domain, l["domain"]),
                                         "Do not click. Ask the sender to send the file through a channel you already trust."))
                break
            if l["file_host"] and not uext and not auth_all_pass:
                findings.append(_finding("file_host_link", "medium", "The link opens a file-sharing account",
                                         "The email says it is from %s but the link opens %s." % (claim_domain, l["domain"]),
                                         "Do not click. Confirm with the sender on a channel you already trust."))
                break
    if link_brand_hits:
        brand, dom, text, url = link_brand_hits[0]
        act = any(w in (text or "").lower() for w in ("open", "view", "continue", "sign", "join", "go to", "log in", "sign in", "accept", "verify", "confirm", "download", "claim"))
        findings.append(_finding("link_text_brand", "high" if act else "medium",
                                 "The link text says %s but opens %s" % (brand, dom),
                                 "Link text: %s. It opens %s (%s)." % (text or brand, dom, url),
                                 "Do not click the link. Open the %s app or type its address yourself." % brand))

    # Invitations and shared-document lures. Read the original sender when the
    # mail is a forward, and check the service name, inviter and document host.
    invite_ctx = is_invite_context(doc.subject, doc.body_text)
    service = invite_service(claimed_name, claim_domain, doc.subject, doc.body_text)
    invite_risky = ""
    workspace = ""
    inviter = inviter_address(doc.body_text)
    if inviter:
        reason = risky_inviter(inviter, service[1][0] if service else "")
        if reason:
            invite_risky = "high" if ("cheap domain" in reason and "digits" in reason) else "medium"
            findings.append(_finding(
                "risky_inviter", invite_risky,
                "The invitation names an outside sender on a suspicious address",
                "Invited by %s. %s. The invitation says it is from %s." % (
                    inviter, reason.capitalize(), service[0] if service else (claimed_name or claim_domain)),
                "Do not accept the invite or open the document. Confirm with the person by phone or in an app you already use."))
    if service and service[0] == "Slack":
        workspace = random_workspace(links_out)
        if workspace:
            findings.append(_finding(
                "random_workspace", "low", "The Slack workspace name looks auto-generated",
                "The invite opens %s. Real teams usually choose a name like their company, not a long mix of letters and numbers." % workspace,
                "Open Slack yourself and check for the workspace. Do not accept an invite from a stranger."))
    if service:
        cross = []
        for l in links_out:
            dom = l.get("domain") or ""
            if not dom:
                continue
            platform = doc_platform(dom)
            if platform and not domain_matches(dom, service[1]) and platform != service[0]:
                key = (platform, dom, l.get("mismatch"))
                if key not in cross:
                    cross.append(key)
        if cross:
            platform, dom, link_mismatch_here = cross[0]
            sev = "high" if (invite_risky == "high" or workspace or link_mismatch_here) else ("medium" if invite_risky else "low")
            findings.append(_finding(
                "cross_service_document", sev,
                "The %s invite opens its document on %s" % (service[0], platform),
                "The message says it is a %s invitation, but the document link opens %s on a different service." % (service[0], dom),
                "Do not open the document or accept the invite from this email. Open %s yourself and check with the person by phone." % service[0]))

    if bad_links and not (auth_all_pass and is_bulk and not is_payment):
        bad = sorted({l["domain"] for l in bad_links})
        if forwarded:
            detail_link = "The forwarded message is from %s, but its links open %s." % (claim_domain, ", ".join(bad[:4]))
        else:
            detail_link = "The email says it is from %s but links open %s." % (claim_domain, ", ".join(bad[:4]))
        link_pressure = is_payment or urgency or invite_ctx or any(link_action(l.get("text", "")) for l in bad_links)
        findings.append(_finding("link_mismatch", "medium" if link_pressure else "low", "Links lead to a different domain",
                                 detail_link,
                                 "Do not click. Open the site by typing its address yourself."))

    # A locked PDF is often sent with the password written in the same email.
    # A password typed by the user is used in memory only and never saved.
    email_passwords = extract_passwords((doc.subject or "") + "\n" + (doc.body_text or ""))
    if password and password.strip() and password.strip() not in email_passwords:
        email_passwords = [password.strip()] + email_passwords

    # Look at what external links really open. Read bytes only; never run them.
    link_scans = []
    if online and (external_links or qr_links):
        candidates = []
        for l in links_out:
            url = l.get("url", "")
            if not url.startswith(("http://", "https://")) or url in flagged_urls:
                continue
            if l.get("source") == "qr code":
                candidates.append((-1, l))
                continue
            if not (l["domain"] and claim_domain and not same_org(l["domain"], claim_domain)):
                continue
            if _benign_link_domain(l["domain"]):
                if not (l.get("file_host") or l.get("url_ext") or l.get("text_ext")):
                    continue
                candidates.append((0, l))
            elif l.get("file_host") or l.get("url_ext") or l.get("text_ext"):
                candidates.append((0, l))
            else:
                candidates.append((1, l))
        seen_urls = set()
        for _, l in sorted(candidates, key=lambda x: x[0]):
            url = l["url"]
            if url in seen_urls:
                continue
            seen_urls.add(url)
            res = inspect_link(url, text=l.get("text", ""), sender_domain=claim_domain, passwords=email_passwords)
            link_scans.append(res)
            for f in res.get("findings", []):
                findings.append(_finding(f["code"], f["severity"], f["title"], f["detail"], f["advice"]))
            if len(seen_urls) >= 3:
                break

    # Attachments: read the bytes as data and look for active content, wrong types and hidden programs.
    risky = [n for n in doc.attachment_names if n.lower().endswith(RISKY_EXT)]
    scans = []
    for att in doc.attachments:
        sc = scan_attachment(att.get("name", "attachment"), att.get("content_type", ""), att.get("data", b""), passwords=email_passwords)
        scans.append(sc)
        for f in sc.get("findings", []):
            findings.append(_finding(f["code"], f["severity"], f["title"], f["detail"], f["advice"]))
    # Inline images can carry hidden scripts, appended programs or image bombs too.
    for img in doc.images:
        sc = scan_attachment("%s (inline image)" % (img.get("name") or "inline-image"), img.get("content_type", ""), img.get("data", b""), passwords=email_passwords)
        scans.append(sc)
        for f in sc.get("findings", []):
            findings.append(_finding(f["code"], f["severity"], f["title"], f["detail"], f["advice"]))
    if risky and not any(f["code"] in ("dangerous_attachment", "web_attachment") for f in findings):
        findings.append(_finding("risky_attachment", "high", "The email carries a file that can run code or hide files",
                                 "Attachment: %s." % ", ".join(risky),
                                 "Do not open it. Keep the email as evidence and report it."))

    # Pressure and greeting. Only count pressure that sits next to money or in the subject.
    payment_context = ("pay", "payment", "invoice", "transfer", "remittance", "beneficiary", "account number",
                       "subscription", "billing", "deposit", "wire", "refund", "amount", "ngn", "₦", "$")
    subject_low = (doc.subject or "").lower()
    urgent_hits = []
    for h in urgency:
        ctx = (h.get("context") or "").lower()
        if h["word"] in subject_low or any(w in ctx for w in payment_context):
            urgent_hits.append(h)
    if is_payment and urgent_hits:
        findings.append(_finding("urgency", "low", "The email pushes you to act fast",
                                 "Pressure words found: %s." % ", ".join(h["word"] for h in urgent_hits[:5]),
                                 "Take your time. Real suppliers accept a phone call."))
    if is_payment and not is_bulk and find_generic_greeting(doc.body_text):
        findings.append(_finding("generic_greeting", "low", "It greets you like a stranger",
                                 "It starts with 'Dear customer' or similar instead of your name.",
                                 "A real supplier you pay already knows your name."))

    # Extortion, stolen patient data and staff password lures.
    low_text = (doc.subject + "\n" + doc.body_text).lower()
    # Do not treat the payment method name "Scan to Pay" as a QR request on its own.
    qr_hits = [t for t in ["qr code", "qr-code", "scan the qr", "scan this qr", "scan the code", "scan code"] if t in low_text]
    if re.search(r"\bscan to pay\b", low_text) and re.search(r"\b(qr|qr code|scan the qr|scan this qr|scan the code)\b", low_text):
        qr_hits.append("scan to pay")
    if qr_payments:
        bits = []
        for q in qr_payments[:3]:
            detail = q.get("text", "")
            if q.get("payee"):
                detail += " (payee %s)" % q["payee"]
            bits.append("Image %s: %s" % (q.get("source", "image"), detail[:220]))
        findings.append(_finding("qr_payment", "medium", "The QR code contains payment details",
                                 "Hold read the QR code in this email. " + " | ".join(bits),
                                 "Do not scan or pay from this code. Compare the payee and account with your saved supplier, and call the supplier on the number you already have."))
    elif qr_hits and is_payment:
        findings.append(_finding("qr_payment", "medium", "The email talks about a QR payment code Hold could not read",
                                 "Words found: %s. Hold found no readable QR image in this email." % ", ".join(qr_hits[:3]),
                                 "Do not scan a code from an email. Open your bank app and pay only the account you saved."))
    health_terms = ["patient record", "patient data", "medical record", "patient information", "health record", "hospital record", "clinic record"]
    leak_terms = ["leak", "publish", "release the data", "sell the data", "sell your data", "expose", "ransom", "bitcoin", "btc", "usdt", "crypto", "pay within", "pay us", "payment", "encrypted"]
    if any(t in low_text for t in health_terms) and any(t in low_text for t in leak_terms):
        findings.append(_finding("health_data_threat", "high", "The email threatens to leak patient records",
                                 "It talks about patient or medical records and a leak, a sale, or a payment demand.",
                                 "Do not pay or reply. Keep the email. Report it to your data protection officer and the police."))
    extortion_terms = ["ransom", "bitcoin", "btc", "usdt", "monero", "crypto", "encrypted your files", "locked your files", "your files are", "pay within", "hours to pay"]
    ext_hits = [t for t in extortion_terms if t in low_text]
    if len(ext_hits) >= 2:
        findings.append(_finding("extortion", "high", "The email demands a ransom or a crypto payment",
                                 "Words found: %s." % ", ".join(ext_hits[:5]),
                                 "Do not pay. Keep the email as evidence and call your security team or the police."))
    strong_cred = ["enter your password", "provide your password", "send your password",
                   "confirm your password", "update your password", "reset your password", "verify your password",
                   "password has expired", "password will expire", "password expires", "your password is",
                   "login to your account", "log in to your account", "sign in to your account",
                   "click here to login", "click here to sign in", "click below to login", "click below to sign in",
                   "sign in at", "log in at", "login at", "sign in here", "log in here", "login here",
                   "verify your account", "confirm your account", "account will be closed", "account locked",
                   "account suspended", "account will be suspended", "account will be deactivated",
                   "account has been suspended", "account is suspended", "reactivate your account",
                   "restore your account", "verify your identity", "update your payment",
                   "mailbox is full", "mailbox will be", "webmail login",
                   "microsoft 365 login", "office 365 login"]
    weak_cred = ["password", "login", "sign in", "log in", "verify your account", "account locked", "account suspended",
                 "confirm your identity", "confirm your details", "verify your details", "unusual sign-in",
                 "unusual sign in", "unusual activity", "suspicious sign-in", "suspicious activity",
                 "new sign-in", "new login", "security alert", "update your billing", "payment method is invalid",
                 "billing problem"]
    strong_hits = _actionable_cred_hits(low_text, strong_cred)
    weak_hits = _actionable_cred_hits(low_text, weak_cred)
    link_bad = any(l["mismatch"] for l in links_out)
    if (strong_hits or (link_bad and weak_hits) or (risky and len(weak_hits) >= 2)) and not (auth_all_pass and not link_bad and not risky):
        sev = "high" if (link_bad or risky) else "medium"
        shown = strong_hits or weak_hits
        findings.append(_finding("credential_lure", sev, "The email tries to get a password or a sign-in",
                                 "Words found: %s." % ", ".join(shown[:5]),
                                 "Do not click. Go to the site by typing its address yourself and tell your IT team."))

    # Keep one finding per code, strongest severity first.
    order = {"high": 0, "medium": 1, "low": 2}
    uniq = {}
    for f in findings:
        if f["code"] not in uniq or order[f["severity"]] < order[uniq[f["code"]]["severity"]]:
            uniq[f["code"]] = f
    findings = sorted(uniq.values(), key=lambda f: order[f["severity"]])

    ip_location = lookup_ip(doc.sender_ip) if online else {
        "ip": doc.sender_ip, "ok": False, "city": "", "region": "", "country": "", "provider": "",
        "asn": "", "datacenter": False, "webmail": False, "proxy": False, "note": "Offline mode: location lookup did not run."}
    auth = {
        "spf": spf, "dkim": dkim_res, "dmarc": dmarc,
        "server_seen": auth_results_summary(doc.auth_results), "auth_results_raw": doc.auth_results[:800],
        "sender_ip": doc.sender_ip,
        "ip_location": ip_location,
        "remote_images_note": remote_qr_note,
        "envelope_from": envelope_from,
    }
    ai_style = detect_ai_style((doc.subject or "") + "\n" + (doc.body_text or ""))
    payments = {
        "is_payment": is_payment,
        "keywords": [h["word"] for h in pw][:10],
        "change_words": [h["word"] for h in change][:10],
        "urgency_words": [h["word"] for h in urgency][:10],
        "amounts": amounts[:10],
        "accounts": accounts[:8],
        "supplier": (supplier or {}).get("name", "") if supplier else "",
        "claimed_supplier": (claimed_supplier or {}).get("name", "") if claimed_supplier else "",
        "bank_check": bank_check,
    }
    # A Hold notice has a link to Hold, a different Reply-To address and a
    # login page on Hold. Once the sender address is Hold's own and the mail
    # passed authentication, these are expected.
    own_mail = _is_own_mail(doc, auth_all_pass, online, auth.get("server_seen") or {})
    if own_mail:
        findings = []
    return _report(doc, findings, auth, {"domain": domain_info, "payments": payments, "links": links_out,
                                         "attachments": doc.attachment_names, "files": scans, "qr_codes": qr_facts,
                                         "link_scans": link_scans, "ai_style": ai_style, "forwarded": forwarded,
                                         "own_mail": own_mail,
                                         "impersonation": {"brand": bank_brand, "domain": doc.from_domain} if bank_brand else {}},
                   filename=filename, online=online)


def _is_own_mail(doc, auth_all_pass: bool, online: bool, server_seen: dict | None = None) -> bool:
    """True for a signed Hold notice sent from a configured Hold address.

    SPF, DKIM and DMARC must pass. A copied From address alone is not enough.
    When a live DNS check fails, the receiving mail server's recorded
    Authentication-Results header can confirm the same three checks.
    """
    if not online:
        return False
    addr = (doc.from_addr or "").strip().lower()
    if addr not in config.OWN_SENDERS:
        return False
    if auth_all_pass:
        return True
    seen = server_seen or {}
    return seen.get("dmarc") == "pass" or (seen.get("spf") == "pass" and seen.get("dkim") == "pass")


def _report(doc, findings, auth, extra, filename="", online=True) -> dict:
    own_mail = bool((extra or {}).get("own_mail"))
    score = sum(SEVERITY_WEIGHT.get(f["severity"], 0) for f in findings)
    highs = [f for f in findings if f["severity"] == "high"]
    mediums = [f for f in findings if f["severity"] == "medium"]
    impersonation = (extra or {}).get("impersonation") or {}
    if own_mail:
        score = 0
        verdict = "OK"
        headline = "Message from Hold."
    elif highs or score >= 40:
        verdict = "HOLD"
        headline = "Stop. Do not pay or reply."
        if impersonation.get("brand"):
            headline = "This is not from %s. Do not click or reply." % impersonation["brand"]
    elif score >= 15:
        verdict = "CHECK"
        headline = "Be careful. Confirm by phone first."
    else:
        verdict = "OK"
        headline = "No red flags found."

    domain_info = (extra or {}).get("domain", {})
    payments = (extra or {}).get("payments", {})
    links = (extra or {}).get("links", [])
    attachments = (extra or {}).get("attachments", [])
    qr_codes = (extra or {}).get("qr_codes", [])
    files = (extra or {}).get("files", [])

    issues = len(findings)
    summary = []
    if own_mail:
        summary.append("This message came from Hold's own mail service and passed authentication. Its links open Hold.")
    elif verdict == "HOLD":
        if impersonation.get("brand"):
            summary.append("The sender used the %s name, but the message came from %s." % (impersonation["brand"], impersonation.get("domain") or "another domain"))
        summary.append("%d red flag%s found. The message looks like fraud." % (issues, "" if issues == 1 else "s"))
    elif verdict == "CHECK":
        summary.append("%d warning%s found. Do not act until you confirm." % (issues, "" if issues == 1 else "s"))
    else:
        summary.append("0 red flags found in the checks that ran.")
        if payments.get("is_payment"):
            summary.append("It is a payment email. Confirm by phone before you pay.")
    if not online:
        summary.append("Network checks were off. SPF, DKIM, DMARC and domain age were not checked.")
    forwarded = (extra or {}).get("forwarded") or {}
    if forwarded.get("from_addr"):
        summary.append("Forwarded message. Hold read the quoted sender %s <%s>. SPF, DKIM and DMARC apply to the forwarder, not to the quoted sender." % (
            forwarded.get("from_name") or "unknown", forwarded.get("from_addr", "")))

    return {
        "ok": True,
        "checked_at": now_iso(),
        "file": filename,
        "sha256": doc.sha256,
        "size": doc.size,
        "verdict": verdict,
        "score": score,
        "headline": headline,
        "summary": summary,
        "counts": {"high": len(highs), "medium": len(mediums), "low": sum(1 for f in findings if f["severity"] == "low")},
        "findings": findings,
        "email": {
            "from_name": doc.from_name, "from_addr": doc.from_addr, "from_domain": doc.from_domain,
            "reply_to_addr": doc.reply_to_addr, "reply_to_domain": doc.reply_to_domain,
            "return_path": doc.return_path, "to": doc.to, "subject": doc.subject,
            "date": doc.date, "message_id": doc.message_id, "sender_ip": doc.sender_ip,
            "received_count": len(doc.received), "received": doc.received[:8], "dkim_signatures": len(doc.dkim_headers),
        },
        "auth": auth or {},
        "domain": domain_info,
        "payments": payments,
        "links": links,
        "attachments": attachments,
        "files": files,
        "link_scans": (extra or {}).get("link_scans", []),
        "qr_codes": qr_codes,
        "ai_style": (extra or {}).get("ai_style", {}),
        "forwarded": (extra or {}).get("forwarded", {}),
        "own_mail": own_mail,
        "body_excerpt": (doc.body_text or "")[:1500],
    }

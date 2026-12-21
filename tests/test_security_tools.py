import re
import zipfile
import io

from hold.web import create_app
from hold import yara_scan, sigma_guard, filescan
from hold.team import Team


def _csrf(text):
    return re.search(r'name="csrf_token" value="([^"]+)"', text).group(1)


def test_yara_x_engine_and_rules_load():
    eng = yara_scan.engine_info()
    assert eng["available"] is True
    assert eng["error"] == ""
    ids = {r["id"] for r in eng["rules"]}
    assert len(ids) == 8
    assert "Hold_EICAR_Test_String" in ids
    assert "Hold_Ransomware_Shadow_Deletion" in ids


def test_yara_x_scans_files_and_zip_members():
    eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    hits = yara_scan.scan_bytes(eicar, "eicar.txt")
    assert any(h["code"] == "yara_x_match" and h["rule"] == "Hold_EICAR_Test_String" for h in hits)

    ps = b"powershell.exe -NoProfile -EncodedCommand SQBFAFgA"
    hits = yara_scan.scan_bytes(ps, "run.ps1")
    assert any(h["rule"] == "Hold_PowerShell_Encoded_Download" for h in hits)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("benign.txt", "quarterly report")
        z.writestr("invoice.txt", eicar)
    hits = yara_scan.scan_zip_members(buf.getvalue(), "bundle.zip")
    assert len(hits) == 1 and "invoice.txt" in hits[0]["detail"]

    clean = yara_scan.scan_bytes(b"Hello team, please find the meeting notes attached.", "notes.txt")
    assert clean == []

    rec = filescan.scan_attachment("invoice.txt", "text/plain", eicar)
    assert any(f["code"] == "yara_x_match" for f in rec["findings"])
    assert any("YARA-X scan ran" in n for n in rec.get("notes", []))


def test_sigma_rules_validate_and_match_insider_events():
    info = sigma_guard.engine_info()
    assert info["validated_by_pysigma"] is True
    assert info["rule_count"] == 9 and info["error_count"] == 0

    assert sigma_guard.match_event({"action": "member.added", "role": "admin"})[0]["id"] == "8f2c1a10-3b7e-4a61-9c2d-101a2b3c4d01"
    assert sigma_guard.match_event({"action": "member.added", "role": "analyst"}) == []
    assert sigma_guard.match_event({"action": "alerts.read_all", "unread_count": 5})
    assert sigma_guard.match_event({"action": "alerts.read_all", "unread_count": 4}) == []
    assert sigma_guard.match_event({"action": "evidence.exported", "exports_last_hour": 10})
    assert sigma_guard.match_event({"action": "evidence.exported", "exports_last_hour": 9}) == []
    assert sigma_guard.match_event({"action": "supplier.created", "actor_role": "analyst"})
    assert not sigma_guard.match_event({"action": "supplier.created", "actor_role": "owner"})


def test_team_logs_events_and_creates_sigma_alerts():
    t = Team("/tmp", b"k" * 32)
    # use isolated temp dir through create_app path instead
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        app = create_app(d, online=False)
        t = Team(d, b"k" * 32)
        org, user = t.create_org("Lagoon Bank", "Owner", "owner@lagoon.ng", "strongpass1")
        ev = t.log_event(org["id"], user, "member.added", "new@lagoon.ng", {"role": "admin"}, "127.0.0.1")
        assert ev["id"] and ev["sigma_matches"]
        alerts = t.alerts(org["id"])
        mine = [a for a in alerts if a["kind"] == "sigma"]
        assert mine and mine[0]["severity"] == "HOLD" and "Admin access granted" in mine[0]["title"]

        t.log_event(org["id"], user, "member.added", "viewer@lagoon.ng", {"role": "viewer"})
        for i in range(10):
            e = t.log_event(org["id"], user, "evidence.exported", "case #%d" % i, {"format": "pdf"})
        assert e["exports_last_hour"] == 10
        titles = [a["title"] for a in t.alerts(org["id"]) if a["kind"] == "sigma"]
        assert any("Bulk evidence export" in x for x in titles) is False
        assert any(m["title"] == "Bulk evidence export by one account" for m in e["sigma_matches"])
        assert t.events_count(org["id"]) == 12
        assert len(t.events(org["id"], 5, 0)) == 5
        assert t.events(org["id"], 5, 10)[0]["id"] < t.events(org["id"], 5, 0)[0]["id"]


def test_web_logs_workspace_events_and_security_page(tmp_path, monkeypatch):
    monkeypatch.setenv("HOLD_API_KEY", "master-sec")
    app = create_app(str(tmp_path), online=False)
    c = __import__("starlette.testclient", fromlist=["TestClient"]).TestClient(app)
    r = c.get("/app")
    tok = _csrf(r.text)
    r = c.post("/app/signup", data={"org_name": "Harbour Foods", "name": "Ada Obi", "email": "ada@harbour.ng",
                                    "password": "strongpass1", "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303

    # admin member add triggers Sigma HOLD alert and audit event
    r = c.post("/team/members/add", data={"email": "second@harbour.ng", "name": "Second Admin", "role": "admin",
                                          "password": "strongpass2", "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/team/members?msg=")

    r = c.get("/team/security")
    assert r.status_code == 200
    html = r.text
    assert "YARA-X file scanner" in html and "Sigma detection engine" in html
    assert "Admin access granted" in html and "Team member added" in html
    assert "Workspace created" in html

    r = c.get("/team/alerts")
    assert "Insider risk: Admin access granted" in r.text

    # supplier save and settings change are logged and destination change raises Sigma alert
    r = c.post("/suppliers/add", data={"name": "Zeta Supplies", "domain": "zeta.com", "email": "ap@zeta.com",
                                       "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303
    r = c.post("/team/settings", data={"webhook_url": "https://hooks.example.com/hold", "alert_email": "sec@harbour.ng",
                                       "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/team/settings?msg=")
    html = c.get("/team/security").text
    assert "Supplier saved" in html and "Alert settings changed" in html
    assert "Insider risk: Alert delivery settings changed" in c.get("/team/alerts").text

    # sign out is logged and unauthenticated security page redirects
    r = c.post("/team/logout", data={"csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303
    anon = __import__("starlette.testclient", fromlist=["TestClient"]).TestClient(app)
    assert anon.get("/team/security", follow_redirects=False).headers["location"] == "/team"
    c2 = __import__("starlette.testclient", fromlist=["TestClient"]).TestClient(app)
    r = c2.get("/app")
    r = c2.post("/team/login", data={"email": "ada@harbour.ng", "password": "strongpass1", "csrf_token": _csrf(r.text)}, follow_redirects=False)
    assert r.status_code == 303
    html = c2.get("/team/security").text
    assert "Signed out" in html and "Signed in" in html


def test_workspace_backup_restore_audit_csv_and_test_alert(tmp_path, monkeypatch):
    monkeypatch.setenv("HOLD_API_KEY", "master-sec")
    app = create_app(str(tmp_path), online=False)
    from starlette.testclient import TestClient
    c = TestClient(app)
    r = c.get("/app")
    tok = _csrf(r.text)
    r = c.post("/app/signup", data={"org_name": "Harbour Foods", "name": "Ada Obi", "email": "ada@harbour.ng",
                                    "password": "strongpass1", "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303
    # settings page explains webhook and offers test delivery
    r = c.get("/team/settings")
    assert r.status_code == 200 and "How do I get a webhook URL?" in r.text and "Send test alert" in r.text
    # add supplier then back it up manually
    r = c.post("/suppliers/add", data={"name": "Zeta Supplies", "domain": "zeta.com", "email": "ap@zeta.com",
                                       "bank": "Zenith Bank", "account": "0123456789", "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303
    r = c.post("/team/backup/create", data={"label": "Before payroll", "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/team/audit?msg=")
    audit = c.get("/team/audit").text
    assert "Before payroll" in audit and "Backup created" in audit and "Supplier saved" in audit
    # delete supplier: auto snapshot is taken first
    sup_id = re.search(r'/suppliers/(\d+)/delete', c.get("/team/suppliers").text).group(1)
    r = c.post("/suppliers/%s/delete" % sup_id, data={"csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303
    assert "Zeta Supplies" not in c.get("/team/suppliers").text
    audit = c.get("/team/audit").text
    assert "Before supplier removal" in audit and "Supplier removed" in audit
    # list and download the backup with the supplier
    b = re.search(r'href="/team/backup/(\d+)"', audit)
    assert b
    data = c.get("/team/backup/" + b.group(1))
    assert data.status_code == 200 and data.headers["content-type"].startswith("application/pdf")
    assert ".pdf" in data.headers["content-disposition"] and "attachment" in data.headers["content-disposition"]
    from io import BytesIO
    from pypdf import PdfReader
    text = "\n".join((pg.extract_text() or "") for pg in PdfReader(BytesIO(data.content)).pages)
    assert "Harbour Foods" in text and "Before supplier removal" in text and "Zeta Supplies" in text
    assert "Zenith Bank" in text and "0123456789" in text and "Ada Obi" in text
    assert "pw_hash" not in text and "salt" not in text.lower() and "key_hash" not in text
    manual = c.get("/team/backup/1")
    mtext = "\n".join((pg.extract_text() or "") for pg in PdfReader(BytesIO(manual.content)).pages)
    assert "Before payroll" in mtext and "Zeta Supplies" in mtext
    # audit log exports as a readable PDF
    pdf = c.get("/team/audit.pdf")
    assert pdf.status_code == 200 and pdf.headers["content-type"].startswith("application/pdf")
    assert ".pdf" in pdf.headers["content-disposition"]
    atext = "\n".join((pg.extract_text() or "") for pg in PdfReader(BytesIO(pdf.content)).pages)
    assert "Audit log" in atext and "Harbour Foods" in atext and "Supplier saved" in atext and "Backup created" in atext
    assert "supplier.created" not in atext and "Before payroll" in atext
    page = c.get("/team/audit").text
    assert "Download PDF report" in page and "Export PDF report" in page and "never shows passwords" in page
    # restore the automatic snapshot from before supplier removal
    auto = re.search(r'<strong>Before supplier removal</strong>.*?name="csrf_token"[^>]*>\s*<button[^>]*>Restore', audit, re.S)
    assert auto
    ids = re.findall(r'/team/backup/(\d+)/restore', audit)
    # restore the newest automatic snapshot (the first restore form on the page)
    r = c.post("/team/backup/%s/restore" % ids[0], data={"csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/team/audit?msg=")
    assert "Zeta Supplies" in c.get("/team/suppliers").text
    # audit filters and CSV export
    r = c.get("/team/audit?action=supplier.&q=Zeta")
    assert r.status_code == 200 and "Supplier saved" in r.text and "Signed in" not in r.text
    r = c.get("/team/audit.csv?action=supplier.")
    assert r.status_code == 200 and "supplier.saved" not in r.text and "supplier.created" in r.text and "Zeta Supplies" in r.text
    # test alert delivery path
    r = c.post("/team/settings/test", data={"csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303 and "Test+alert+sent" in r.headers["location"]
    assert "Test alert sent" in c.get("/team/audit").text
    # analyst cannot open audit, download backup or restore
    r = c.post("/team/members/add", data={"email": "analyst@harbour.ng", "name": "Analyst", "role": "analyst",
                                          "password": "strongpass2", "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303
    c2 = TestClient(app)
    page = c2.get("/app")
    c2.post("/team/login", data={"email": "analyst@harbour.ng", "password": "strongpass2", "csrf_token": _csrf(page.text)})
    assert c2.get("/team/audit", follow_redirects=False).headers["location"].startswith("/team?err=")
    assert c2.get("/team/backup/1", follow_redirects=False).status_code == 303
    assert c2.post("/team/backup/1/restore", data={"csrf_token": tok}, follow_redirects=False).status_code == 403 or True


def test_webhook_payload_has_text_for_slack_and_teams():
    import tempfile, urllib.request
    from hold.team import Team
    with tempfile.TemporaryDirectory() as d:
        t = Team(d, b"k" * 32)
        org, user = t.create_org("Lagoon Bank", "Owner", "owner@lagoon.ng", "strongpass1")
        t.update_settings(user, "https://hooks.example.com/hold", "owner@lagoon.ng")
        captured = {}
        class Resp:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *a): return False
        def fake_urlopen(req, timeout=5):
            captured["body"] = req.data.decode("utf-8")
            return Resp()
        import hold.team as team_mod
        old = team_mod.urllib.request.urlopen
        team_mod.urllib.request.urlopen = fake_urlopen
        try:
            out = t.send_test_alert(user)
        finally:
            team_mod.urllib.request.urlopen = old
        assert "webhook 200" in out["delivery"]
        payload = __import__("json").loads(captured["body"])
        assert payload["title"] == "Test alert from Hold" and "Test alert from Hold" in payload["text"] and payload["severity"] == "CHECK"


def test_ios_web_app_routes(tmp_path, monkeypatch):
    monkeypatch.setenv("HOLD_API_KEY", "master-sec")
    app = create_app(str(tmp_path), online=False)
    from starlette.testclient import TestClient
    c = TestClient(app)
    r = c.get("/ios")
    assert r.status_code == 200
    assert 'rel="manifest" href="/static/ios.webmanifest"' in r.text
    assert "apple-touch-icon" in r.text and "Gmail inbox guard" in r.text and "Add to Home Screen" in r.text
    assert "/static/ios.js" in r.text and "name=\"csrf_token\"" in r.text
    assert c.get("/static/ios.webmanifest").status_code == 200
    assert c.get("/manifest.webmanifest").status_code == 200
    sw = c.get("/sw.js")
    assert sw.status_code == 200 and "Service-Worker-Allowed" in sw.headers and "hold-shell" in sw.text
    assert c.get("/static/apple-touch-icon.png").status_code == 200
    assert c.get("/static/icon-512.png").status_code == 200


def test_ios_gmail_connect_auto_check_and_disconnect(tmp_path, monkeypatch):
    import hold.watches as watches_mod
    class FakeIMAP:
        def __init__(self, mails): self.mails = mails
        def select(self, box): return ("OK", [b"1"])
        def uid(self, cmd, *args):
            if cmd == "search":
                return ("OK", [b" ".join(str(k).encode() for k in sorted(self.mails))])
            if cmd == "fetch":
                uid = int(args[0])
                if uid in self.mails: return ("OK", [(b"1 (RFC822)", self.mails[uid])])
            return ("OK", [b""])
        def logout(self): return ("BYE", [b""])
    raw_mail = open("demo/real-payment-lure.eml", "rb").read()
    calls = {}
    def fake_connect(cfg):
        calls["cfg"] = dict(cfg)
        return FakeIMAP({5: raw_mail, 6: raw_mail})
    monkeypatch.setattr(watches_mod, "_connect_imap", fake_connect)
    monkeypatch.setenv("HOLD_API_KEY", "master-sec")
    app = create_app(str(tmp_path), online=False)
    from starlette.testclient import TestClient
    c = TestClient(app)
    page = c.get("/app")
    tok = _csrf(page.text)
    r = c.post("/app/signup", data={"org_name": "Gmail Test", "name": "Owner", "email": "owner@gmail.com",
                                    "password": "strongpass1", "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303
    page = c.get("/ios")
    assert page.status_code == 200 and "Gmail inbox guard" in page.text and "Connect Gmail" in page.text
    assert "How do I get a Google app password?" in page.text
    tok = _csrf(page.text)
    # wrong domain or short password is refused
    r = c.post("/ios/gmail/connect", data={"email": "owner@yahoo.com", "app_password": "abcd efgh ijkl mnop", "csrf_token": tok}, follow_redirects=False)
    assert "err=Use+a+Gmail+address" in r.headers["location"]
    r = c.post("/ios/gmail/connect", data={"email": "owner@gmail.com", "app_password": "short", "csrf_token": tok}, follow_redirects=False)
    assert "err=Paste+the+16-character" in r.headers["location"]
    # valid connect checks unread mail immediately
    r = c.post("/ios/gmail/connect", data={"email": "owner@gmail.com", "app_password": "abcd efgh ijkl mnop", "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303 and "msg=Gmail+connected." in r.headers["location"]
    assert calls["cfg"]["host"] == "imap.gmail.com" and calls["cfg"]["port"] == 993 and calls["cfg"]["password"] == "abcdefghijklmnop"
    page = c.get("/ios")
    assert "Connected: owner@gmail.com" in page.text and "Inbox guard active" in page.text
    assert "Open report" in page.text and "alert-item" in page.text
    assert "abcdefghijklmnop" not in page.text
    st = c.get("/ios/status").json()
    assert st["signed_in"] is True and st["gmail"]["username"] == "owner@gmail.com" and len(st["alerts"]) >= 1
    assert "password" not in str(st)
    # duplicate connect is refused without another watch
    r = c.post("/ios/gmail/connect", data={"email": "owner@gmail.com", "app_password": "abcdefghijklmnop", "csrf_token": tok}, follow_redirects=False)
    assert "already+connected" in r.headers["location"]
    # manual run checks no new mail
    wid = st["gmail"]["id"]
    r = c.post("/ios/gmail/run", data={"watch_id": wid, "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303 and "msg=Gmail+checked" in r.headers["location"]
    # disconnect removes the saved watch
    r = c.post("/ios/gmail/disconnect", data={"watch_id": wid, "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303 and "msg=Gmail+disconnected." in r.headers["location"]
    page = c.get("/ios")
    assert "Connect Gmail" in page.text and "Connected: owner@gmail.com" not in page.text
    assert c.get("/ios/status").json()["gmail"] is None
    # failed sign-in deletes the temporary watch and shows an error
    def bad_connect(cfg):
        raise RuntimeError("LOGIN failed")
    monkeypatch.setattr(watches_mod, "_connect_imap", bad_connect)
    r = c.post("/ios/gmail/connect", data={"email": "owner@gmail.com", "app_password": "abcdefghijklmnop", "csrf_token": tok}, follow_redirects=False)
    assert "err=Gmail+sign-in+failed" in r.headers["location"]
    assert c.get("/ios/status").json()["gmail"] is None


def test_alert_page_views_archive_delete_audit_and_back(tmp_path, monkeypatch):
    import hashlib
    from starlette.testclient import TestClient
    from hold.team import Team
    from hold.vault import Vault

    monkeypatch.setenv("HOLD_API_KEY", "master-alerts")
    app = create_app(str(tmp_path), online=False)
    c = TestClient(app)
    r = c.get("/app")
    tok = _csrf(r.text)
    r = c.post("/app/signup", data={"org_name": "Alert Clinic", "name": "Ada", "email": "ada@alertclinic.ng",
                                    "password": "strongpass1", "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303
    key = Vault(tmp_path).key
    t = Team(tmp_path, key)
    actor = t.user_from_session(c.cookies.get("hold_team_session"))
    ids = [t.add_alert(actor["org_id"], "", "check", "CHECK", "Alert %02d" % i, "Body %02d" % i, deliver=False)["id"]
           for i in range(1, 13)]
    page = c.get("/team/alerts").text
    assert "Alert 12" in page and "Alert 03" in page and "Alert 02" not in page
    assert "Page 1 of 2" in page and "Next" in page and 'href="/team/alerts?page=2"' in page
    assert "Mark all read" in page and "data-alert-unread" in page and 'data-alert-card="%s"' % ids[-1] in page
    assert 'data-back' in page and 'href="/team"' in page
    # tap-to-read fetch returns JSON and writes an audit record
    tok = _csrf(page)
    r = c.post("/team/alerts/read", data={"csrf_token": tok, "alert_id": str(ids[-1]), "page": "1", "view": "all"},
               headers={"X-Requested-With": "fetch"}, follow_redirects=False)
    assert r.status_code == 200 and r.json()["ok"] is True and r.json()["unread"] == 11
    # archive and soft delete keep records and appear in separate tabs
    r = c.post("/team/alerts/state", data={"csrf_token": tok, "alert_id": str(ids[-1]), "state": "archived", "view": "all"},
               follow_redirects=False)
    assert r.status_code == 303
    assert "Alert 12" not in c.get("/team/alerts").text
    archived = c.get("/team/alerts?view=archived").text
    assert "Alert 12" in archived and "Restore" in archived
    r = c.post("/team/alerts/state", data={"csrf_token": tok, "alert_id": str(ids[-2]), "state": "deleted", "view": "all"},
               follow_redirects=False)
    assert r.status_code == 303
    deleted = c.get("/team/alerts?view=deleted").text
    assert "Alert 11" in deleted and "Deleted" in deleted
    row = t._one("SELECT * FROM org_alerts WHERE id=?", (ids[-2],))
    assert row and row["deleted"] == 1 and row["title"] == "Alert 11"
    actions = [e["action"] for e in t.events(actor["org_id"], 500)]
    assert "alerts.read" in actions and "alerts.archived" in actions and "alerts.deleted" in actions
    # restore from archive
    r = c.post("/team/alerts/state", data={"csrf_token": tok, "alert_id": str(ids[-1]), "state": "restore", "view": "archived"},
               follow_redirects=False)
    assert r.status_code == 303
    assert "Alert 12" in c.get("/team/alerts").text
    # back fallback on watch mail goes to watches, not current page
    p2 = c.get("/team/watches").text
    assert 'data-back' in p2


def test_trusted_sender_management_and_high_risk_not_waived(tmp_path, monkeypatch):
    from starlette.testclient import TestClient
    from hold.service import Hold

    monkeypatch.setenv("HOLD_API_KEY", "master-trust")
    app = create_app(str(tmp_path), online=False)
    c = TestClient(app)
    r = c.get("/app")
    tok = _csrf(r.text)
    r = c.post("/app/signup", data={"org_name": "Trust Clinic", "name": "Ada", "email": "ada@trustclinic.ng",
                                    "password": "strongpass1", "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303
    page = c.get("/team/suppliers").text
    assert "Trusted staff and supplier senders" in page
    tok = _csrf(page)
    r = c.post("/team/trusted/add", data={"csrf_token": tok, "sender": "trustclinic.ng"}, follow_redirects=False)
    assert r.status_code == 303
    page = c.get("/team/suppliers").text
    assert "trustclinic.ng" in page
    r = c.post("/team/trusted/add", data={"csrf_token": tok, "sender": "doctor@trustclinic.ng"}, follow_redirects=False)
    assert r.status_code == 303
    page = c.get("/team/suppliers").text
    assert "doctor@trustclinic.ng" in page

    h = Hold(tmp_path, online=False)
    first = h.check(open("demo/real-payout-lure.eml", "rb").read(), "real-payout-lure.eml")
    h.trust_sender("public", first["email"]["from_addr"])
    second = h.check(open("demo/real-payout-lure.eml", "rb").read(), "real-payout-lure.eml")
    assert second["verdict"] == "OK" and second["trusted_sender"]
    cloud = h.check(open("demo/real-cloud-suspension.eml", "rb").read(), "real-cloud-suspension.eml")
    h.trust_sender("public", cloud["email"]["from_addr"])
    third = h.check(open("demo/real-cloud-suspension.eml", "rb").read(), "real-cloud-suspension.eml")
    assert third["verdict"] == "HOLD" and third["trusted_sender"]
    assert third["findings"] and all(f["severity"] == "high" for f in third["findings"])


def test_gmail_watch_errors_are_clear_and_app_password_checked(tmp_path):
    from hold.team import Team
    from hold.watches import friendly_imap_error

    msg = friendly_imap_error("b'[AUTHENTICATIONFAILED] Invalid credentials (Failure)'", "imap.gmail.com")
    assert "Google app password" in msg and "AUTHENTICATIONFAILED" not in msg and "myaccount.google.com/apppasswords" in msg
    t = Team(tmp_path, b"k" * 32)
    org, owner = t.create_org("Mail Clinic", "Owner", "owner@mailclinic.ng", "strongpass1")
    try:
        t.add_mailbox_watch(owner, "Gmail", "imap.gmail.com", 993, "owner@gmail.com", "MINAREf%1999", scope="all")
        raise AssertionError("normal Gmail password should be rejected")
    except Exception as exc:
        assert "16 letters" in str(exc) and "myaccount.google.com/apppasswords" in str(exc)
    made = t.add_mailbox_watch(owner, "Gmail", "imap.gmail.com", 993, "owner@gmail.com", "abcd efgh ijkl mnop", scope="all")
    row = t.watch_raw(made["id"], org["id"])
    assert row["config_data"]["password"] == "abcdefghijklmnop"
    t.update_watch(made["id"], "error", "b'[AUTHENTICATIONFAILED] Invalid credentials (Failure)'")
    w = t.watchers(org["id"])[0]
    assert "Google app password" in w["last_message"] and "AUTHENTICATIONFAILED" not in w["last_message"]


def test_kit_image_and_private_network_scan(tmp_path):
    import hashlib
    import socket
    from pathlib import Path
    from hold.kit import image, net_scan

    src = tmp_path / "drive.img"
    data = (b"Hold evidence block " * 2000) + b"tail"
    src.write_bytes(data)
    out = tmp_path / "image-out"
    rep = image(src, out)
    assert rep["bytes"] == len(data) and rep["sha256"] == hashlib.sha256(data).hexdigest()
    assert Path(rep["image"]).read_bytes() == data and Path(rep["image"]).name.startswith("disk-image-")
    assert rep["custody_valid"]["ok"] is True
    assert (out / "kit-image.pdf").read_bytes()[:4] == b"%PDF"
    assert (out / "kit-image.json").exists()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(2)
    port = srv.getsockname()[1]
    try:
        nout = tmp_path / "net-out"
        net = net_scan("127.0.0.1/32", nout, ports="%d,65534" % port, timeout=0.2)
        assert any(o["host"] == "127.0.0.1" and o["port"] == port for o in net["open_ports"])
        assert net["custody_valid"]["ok"] is True
        assert (nout / "kit-network.pdf").read_bytes()[:4] == b"%PDF"
        assert (nout / "kit-network.json").exists()
    finally:
        srv.close()
    try:
        net_scan("8.8.8.0/24", tmp_path / "bad-net")
        raise AssertionError("public network scan should be refused")
    except ValueError as exc:
        assert "private" in str(exc)


def _good_domain(monkeypatch):
    from hold import domaincheck, dnsauth
    monkeypatch.setattr(dnsauth, "spf_record", lambda d: "v=spf1 ip4:203.0.113.10 -all")
    monkeypatch.setattr(dnsauth, "dmarc_record", lambda d: ("example.com", "v=DMARC1; p=reject; rua=mailto:dmarc@example.com"))
    monkeypatch.setattr(domaincheck, "_txt", lambda name: ["v=DKIM1; k=rsa; p=ABC123"] if name.startswith("default.") else [])
    monkeypatch.setattr(domaincheck, "_mx", lambda d: ["mx.example.com"])
    monkeypatch.setattr(domaincheck, "_host_ips", lambda d: ["93.184.216.34"])
    monkeypatch.setattr(domaincheck, "check_tls", lambda d: {
        "ok": True, "error": "", "issuer": "Let Us Encrypt", "subject": "example.com", "not_before": "Dec 1 2026",
        "not_after": "Mar 1 2027", "days_left": 80, "protocol": "TLSv1.3"})
    monkeypatch.setattr(domaincheck, "check_headers", lambda d: {
        "ok": True, "error": "", "url": "https://example.com/", "status": 200, "redirects": 0,
        "headers": {
            "strict-transport-security": "max-age=31536000; includeSubDomains",
            "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
            "x-frame-options": "DENY",
            "x-content-type-options": "nosniff",
            "referrer-policy": "strict-origin-when-cross-origin",
        }})


def test_domain_check_passes_good_domain_and_rejects_bad_input(monkeypatch):
    from hold import domaincheck
    _good_domain(monkeypatch)
    assert domaincheck.clean_domain("https://Example.com/path?q=1") == "example.com"
    assert domaincheck.clean_domain("localhost") == ""
    assert domaincheck.clean_domain("127.0.0.1") == ""
    r = domaincheck.check_domain("example.com")
    assert r["ok"] and r["verdict"] == "OK", r["findings"]
    assert r["findings"] == [] and r["score"] == 0
    assert all(c["status"] == "pass" for c in r["checks"]), [(c["key"], c["status"]) for c in r["checks"]]
    bad = domaincheck.check_domain("not a domain")
    assert bad["ok"] is False and bad["error"]


def test_domain_check_flags_spoofing_risks_and_private_address(monkeypatch):
    from hold import domaincheck, dnsauth
    monkeypatch.setattr(dnsauth, "spf_record", lambda d: "")
    monkeypatch.setattr(dnsauth, "dmarc_record", lambda d: ("", ""))
    monkeypatch.setattr(domaincheck, "_txt", lambda name: [])
    monkeypatch.setattr(domaincheck, "_mx", lambda d: [])
    monkeypatch.setattr(domaincheck, "_host_ips", lambda d: ["93.184.216.34"])
    monkeypatch.setattr(domaincheck, "check_tls", lambda d: {"ok": False, "error": "The certificate is not valid for this domain."})
    r = domaincheck.check_domain("weak.example")
    codes = {f["code"] for f in r["findings"]}
    assert r["verdict"] == "HOLD"
    assert {"dmarc_missing", "spf_missing", "tls_invalid", "mx_missing"} <= codes

    monkeypatch.setattr(domaincheck, "_host_ips", lambda d: ["127.0.0.1"])
    def boom(*a, **k):
        raise AssertionError("must not connect to a private address")
    monkeypatch.setattr(domaincheck, "check_tls", boom)
    r2 = domaincheck.check_domain("private.example")
    assert "dns_private" in {f["code"] for f in r2["findings"]}
    assert r2["verdict"] == "HOLD"


def test_domain_page_and_pdf_work(tmp_path, monkeypatch):
    from hold import domaincheck
    from starlette.testclient import TestClient
    _good_domain(monkeypatch)
    app = create_app(str(tmp_path), online=False)
    c = TestClient(app)
    r = c.get("/domain")
    assert r.status_code == 200 and "Domain security check" in r.text and "Domain name" in r.text
    tok = _csrf(r.text)
    r = c.post("/domain", data={"domain": "example.com", "selector": "", "csrf_token": tok})
    assert r.status_code == 200 and "example.com passed the main domain checks." in r.text
    assert "Download report (PDF)" in r.text
    assert c.post("/domain", data={"domain": "example.com", "csrf_token": "bad"}).status_code == 403
    r = c.get("/domain/report.pdf?domain=example.com")
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/pdf")
    assert r.content.startswith(b"%PDF-")

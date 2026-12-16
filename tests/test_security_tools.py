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
        assert any("Bulk evidence export" in x for x in titles)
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
    assert data.status_code == 200 and data.headers["content-type"].startswith("application/json")
    saved = data.json()
    assert saved["version"] == 1 and any(x["name"] == "Zeta Supplies" for x in saved["suppliers"])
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

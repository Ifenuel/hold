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

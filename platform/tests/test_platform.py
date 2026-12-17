import os
import secrets
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from hold_platform.api import create_app
from hold_platform.config import Settings
from hold_platform.db import make_session_factory


@pytest.fixture()
def platform(tmp_path):
    settings = Settings(database_url="sqlite:///" + str(tmp_path / "platform.db"), secret=secrets.token_urlsafe(48),
                        allow_mock_mail=True, mail_online=False)
    app = create_app(settings)
    client = TestClient(app)
    svc = app.state.service
    a = svc.create_org("Alpha Ltd", "owner@alpha.test", "AlphaPass#1234", "Alpha Owner")
    b = svc.create_org("Beta Ltd", "owner@beta.test", "BetaPass#1234", "Beta Owner")
    def login(email, password):
        r = client.post("/api/v1/auth/login", json={"email": email, "password": password})
        assert r.status_code == 200, r.text
        return {"Authorization": "Bearer " + r.json()["token"]}
    return {"client": client, "svc": svc, "settings": settings, "a": a, "b": b, "ha": login("owner@alpha.test", "AlphaPass#1234"), "hb": login("owner@beta.test", "BetaPass#1234")}


def test_health_and_unauthorised(platform):
    c = platform["client"]
    assert c.get("/healthz").json()["ok"] is True
    assert c.get("/api/v1/devices").status_code == 401
    assert c.post("/api/v1/auth/login", json={"email": "owner@alpha.test", "password": "wrong"}).status_code == 401


def test_enrollment_report_alerts_and_policy(platform):
    c, ha = platform["client"], platform["ha"]
    tok = c.post("/api/v1/enrollment-tokens", headers=ha, json={"label": "Laptop 1"}).json()
    assert tok["token"].startswith("hx_enroll_")
    assert c.get("/api/v1/devices", headers=ha).json()["devices"] == []
    enr = c.post("/api/v1/devices/enroll", json={"token": tok["token"], "device_id": "dev-a1", "name": "Alpha Laptop", "platform": "linux", "os_version": "Ubuntu 24.04", "agent_version": "1.0.0"})
    assert enr.status_code == 200, enr.text
    body = enr.json()
    dev_token = body["device_token"]
    assert body["org_id"] == platform["a"]["org_id"]
    # Token is one-time and enrolment token is one-time.
    assert c.post("/api/v1/devices/enroll", json={"token": tok["token"], "device_id": "dev-a2", "name": "x", "platform": "linux"}).status_code == 401
    # Device policy fetch.
    pol = c.get("/api/v1/devices/me/policy", headers={"Authorization": "Bearer " + dev_token}).json()
    assert pol["policy"]["scan_files"] is True and pol["policy"]["file_upload"] is False
    assert pol["version"] == 1
    # Report upload; server computes risk and creates alerts for high findings.
    rep = c.post("/api/v1/devices/me/reports", headers={"Authorization": "Bearer " + dev_token}, json={
        "report_id": "r-1", "agent_version": "1.0.0",
        "findings": [
            {"severity": "high", "title": "Accessibility service enabled", "detail": "App x has accessibility access", "code": "RISK_COMBO"},
            {"severity": "low", "title": "Developer mode enabled", "detail": "Developer options are on", "code": "DEV_MODE"},
        ],
    })
    assert rep.status_code == 201, rep.text
    rj = rep.json()
    assert rj["risk_score"] == 28 and rj["alerts_created"] == 1
    assert rj["org_id"] == platform["a"]["org_id"]
    # Org A reads its fleet, alerts, audit; report detail.
    devs = c.get("/api/v1/devices", headers=ha).json()["devices"]
    assert len(devs) == 1 and devs[0]["device_id"] == "dev-a1" and devs[0]["risk_score"] == 28
    assert c.get("/api/v1/devices/dev-a1", headers=ha).status_code == 200
    rep_list = c.get("/api/v1/devices/dev-a1/reports", headers=ha).json()["reports"]
    assert len(rep_list) == 1
    assert c.get("/api/v1/reports/" + rj["report_id"], headers=ha).status_code == 200
    alerts = c.get("/api/v1/alerts", headers=ha).json()["alerts"]
    assert len(alerts) == 1 and alerts[0]["title"] == "Accessibility service enabled"
    assert c.post(f"/api/v1/alerts/{alerts[0]['id']}/resolve", headers=ha).json()["alert"]["status"] == "resolved"
    assert c.get("/api/v1/alerts?status=open", headers=ha).json()["alerts"] == []
    audit = c.get("/api/v1/audit", headers=ha).json()["audit"]
    actions = [a["action"] for a in audit]
    assert "org.created" in actions and "auth.login" in actions and "report.uploaded" in actions and "alert.resolved" in actions
    # Policy update changes version and device sees it.
    p = c.put("/api/v1/policy", headers=ha, json={"settings": {"file_upload": True, "report_interval_minutes": 15}}).json()["policy"]
    assert p["version"] == 2 and p["settings"]["file_upload"] is True and p["settings"]["quarantine_mail"] is False
    pol2 = c.get("/api/v1/devices/me/policy", headers={"Authorization": "Bearer " + dev_token}).json()
    assert pol2["version"] == 2 and pol2["policy"]["file_upload"] is True


def test_tenant_isolation_every_endpoint(platform):
    c, ha, hb = platform["client"], platform["ha"], platform["hb"]
    a, b = platform["a"], platform["b"]
    ta = c.post("/api/v1/enrollment-tokens", headers=ha, json={"label": "A device"}).json()["token"]
    da = c.post("/api/v1/devices/enroll", json={"token": ta, "device_id": "alpha-1", "name": "Alpha", "platform": "linux"}).json()
    tb = c.post("/api/v1/enrollment-tokens", headers=hb, json={"label": "B device"}).json()["token"]
    db = c.post("/api/v1/devices/enroll", json={"token": tb, "device_id": "beta-1", "name": "Beta", "platform": "windows"}).json()
    rep = c.post("/api/v1/devices/me/reports", headers={"Authorization": "Bearer " + da["device_token"]}, json={
        "report_id": "alpha-r", "findings": [{"severity": "critical", "title": "Alpha secret finding", "detail": "must not leak"}]}).json()
    alert = c.get("/api/v1/alerts", headers=ha).json()["alerts"][0]
    # Org B cannot see or touch Org A resources through any endpoint.
    assert [d["device_id"] for d in c.get("/api/v1/devices", headers=hb).json()["devices"]] == ["beta-1"]
    assert c.get("/api/v1/devices/alpha-1", headers=hb).status_code == 404
    assert c.get("/api/v1/devices/alpha-1/reports", headers=hb).status_code == 404
    assert c.get(f"/api/v1/reports/{rep['report_id']}", headers=hb).status_code == 404
    assert c.get("/api/v1/alerts", headers=hb).json()["alerts"] == []
    assert c.post(f"/api/v1/alerts/{alert['id']}/resolve", headers=hb).status_code == 404
    audit_b = c.get("/api/v1/audit", headers=hb).json()["audit"]
    assert all(x["org_id"] == b["org_id"] for x in audit_b)
    assert not any("alpha-1" in str(x) or "Alpha secret" in str(x) for x in audit_b)
    users_b = c.get("/api/v1/users", headers=hb).json()["users"]
    assert [u["email"] for u in users_b] == ["owner@beta.test"]
    # Org B's policy is separate from A.
    c.put("/api/v1/policy", headers=hb, json={"settings": {"quarantine_mail": True}})
    assert c.get("/api/v1/policy", headers=ha).json()["policy"]["settings"]["quarantine_mail"] is False
    assert c.get("/api/v1/policy", headers=hb).json()["policy"]["settings"]["quarantine_mail"] is True
    # A device token from B cannot read A data; the report cannot be written to another org.
    hostile = c.post("/api/v1/devices/me/reports", headers={"Authorization": "Bearer " + da["device_token"]}, json={
        "org_id": b["org_id"], "findings": [{"severity": "low", "title": "Spoofed org id"}]})
    assert hostile.status_code == 201 and hostile.json()["org_id"] == a["org_id"]
    # Device token cannot be used as a user session.
    assert c.get("/api/v1/devices", headers={"Authorization": "Bearer " + da["device_token"]}).status_code == 401
    # User token cannot call device-only routes.
    assert c.post("/api/v1/devices/me/reports", headers=ha, json={"findings": []}).status_code == 401
    # Org B's device token works on its own policy only.
    assert c.get("/api/v1/devices/me/policy", headers={"Authorization": "Bearer " + db["device_token"]}).status_code == 200


def test_roles_and_rbac(platform):
    c, ha = platform["client"], platform["ha"]
    org_id = platform["a"]["org_id"]
    owner_id = platform["a"]["user_id"]
    svc = platform["svc"]
    svc.create_user(org_id, owner_id, "viewer@alpha.test", "Viewer", "viewer", "ViewerPass#1234")
    svc.create_user(org_id, owner_id, "analyst@alpha.test", "Analyst", "analyst", "AnalystPass#1234")
    def login(email, pw):
        r = c.post("/api/v1/auth/login", json={"email": email, "password": pw})
        assert r.status_code == 200
        return {"Authorization": "Bearer " + r.json()["token"]}
    hv = login("viewer@alpha.test", "ViewerPass#1234")
    hn = login("analyst@alpha.test", "AnalystPass#1234")
    # Viewer can read fleet, cannot create tokens or change policy.
    assert c.get("/api/v1/devices", headers=hv).status_code == 200
    assert c.post("/api/v1/enrollment-tokens", headers=hv, json={"label": "no"}).status_code == 403
    assert c.put("/api/v1/policy", headers=hv, json={"settings": {}}).status_code == 403
    # Analyst can resolve alerts but cannot manage users or policy.
    tok = c.post("/api/v1/enrollment-tokens", headers=ha, json={"label": "role device"}).json()["token"]
    enr = c.post("/api/v1/devices/enroll", json={"token": tok, "device_id": "role-dev", "name": "Role", "platform": "android"}).json()
    rep = c.post("/api/v1/devices/me/reports", headers={"Authorization": "Bearer " + enr["device_token"]}, json={"findings": [{"severity": "high", "title": "High alert"}]}).json()
    alert = c.get("/api/v1/alerts", headers=ha).json()["alerts"][0]
    assert c.post(f"/api/v1/alerts/{alert['id']}/resolve", headers=hv).status_code == 403
    assert c.post(f"/api/v1/alerts/{alert['id']}/resolve", headers=hn).status_code == 200
    assert c.post("/api/v1/users", headers=hn, json={"email": "x@alpha.test", "password": "LongPassword#1", "role": "viewer"}).status_code == 403
    assert c.get("/api/v1/audit", headers=hn).status_code == 403


# ---- email connectors (local mock HTTP) ----

def test_graph_connector_local_mock():
    import base64
    import httpx
    from hold_platform.mail.microsoft import GraphConnector
    calls = []
    mime = b"From: GTBank <x@12184529.brevosend.com>\r\nSubject: Urgent\r\n\r\nHello"
    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, str(request.url)))
        if request.url.host == "login.microsoftonline.com":
            assert b"client_credentials" in request.content
            return httpx.Response(200, json={"access_token": "tok-graph", "expires_in": 3600})
        assert request.headers.get("authorization") == "Bearer tok-graph"
        if request.method == "GET" and "/mailFolders/inbox/messages" in request.url.path:
            return httpx.Response(200, json={"value": [{"id": "msg-1", "subject": "Urgent", "from": {"emailAddress": {"address": "x@12184529.brevosend.com"}}, "receivedDateTime": "2026-12-15T15:18:34Z", "internetMessageId": "<m1@x>"}]})
        if request.method == "GET" and request.url.path.endswith("/messages/msg-1/$value"):
            return httpx.Response(200, content=mime)
        if request.method == "GET" and request.url.path.endswith("/mailFolders"):
            return httpx.Response(200, json={"value": []})
        if request.method == "POST" and request.url.path.endswith("/mailFolders"):
            return httpx.Response(201, json={"id": "folder-quarantine"})
        if request.method == "POST" and request.url.path.endswith("/messages/msg-1/move"):
            assert b"folder-quarantine" in request.content
            return httpx.Response(200, json={"id": "msg-moved"})
        return httpx.Response(404, json={"error": "not mocked"})
    c = GraphConnector("tenant", "client-id", "client-secret", transport=httpx.MockTransport(handler))
    msgs = c.list_messages("security@alpha.test", 10)
    assert msgs[0]["id"] == "msg-1" and msgs[0]["sender"] == "x@12184529.brevosend.com"
    assert c.fetch_mime("security@alpha.test", "msg-1") == mime
    q = c.quarantine("security@alpha.test", "msg-1")
    assert q["moved"] is True and q["folder_id"] == "folder-quarantine"
    assert any("/users/security%40alpha.test/mailFolders" in u for _, u in calls)


def test_gmail_connector_local_mock():
    import base64
    import json
    import httpx
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from hold_platform.mail.google import GmailConnector
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    mime = b"From: a@example.com\r\nSubject: Test\r\n\r\nBody"
    encoded_mime = base64.urlsafe_b64encode(mime).rstrip(b"=").decode()
    calls = []
    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, str(request.url)))
        if request.url.host == "oauth2.googleapis.com":
            data = request.content.decode()
            assert "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer" in data
            assert "assertion=" in data
            return httpx.Response(200, json={"access_token": "tok-google", "expires_in": 3600})
        assert request.headers.get("authorization") == "Bearer tok-google"
        if request.method == "GET" and request.url.path.endswith("/messages"):
            assert request.url.params.get("q") == "is:unread in:inbox"
            return httpx.Response(200, json={"messages": [{"id": "gm-1"}]})
        if request.method == "GET" and request.url.path.endswith("/messages/gm-1"):
            return httpx.Response(200, json={"raw": encoded_mime})
        if request.method == "GET" and request.url.path.endswith("/labels"):
            return httpx.Response(200, json={"labels": []})
        if request.method == "POST" and request.url.path.endswith("/labels"):
            return httpx.Response(200, json={"id": "Label_Hold"})
        if request.method == "POST" and request.url.path.endswith("/messages/gm-1/modify"):
            body = json.loads(request.content)
            assert body["addLabelIds"] == ["Label_Hold"] and "INBOX" in body["removeLabelIds"]
            return httpx.Response(200, json={"id": "gm-1"})
        return httpx.Response(404, json={"error": "not mocked"})
    acct = {"client_email": "hold@project.iam.gserviceaccount.com", "private_key": pem, "token_uri": "https://oauth2.googleapis.com/token"}
    c = GmailConnector(acct, "admin@alpha.test", transport=httpx.MockTransport(handler))
    assert c.list_messages("admin@alpha.test", 10) == [{"id": "gm-1"}]
    assert c.fetch_mime("admin@alpha.test", "gm-1") == mime
    q = c.quarantine("admin@alpha.test", "gm-1")
    assert q["moved"] is True and q["label_id"] == "Label_Hold"


def test_mail_scan_local_mock_and_tenant_isolation(platform, tmp_path):
    import shutil
    c, ha, hb = platform["client"], platform["ha"], platform["hb"]
    folder = tmp_path / "mockmail"
    folder.mkdir()
    demo = Path(__file__).resolve().parents[2] / "demo"
    for name in ("real-cloud-suspension.eml", "real-payment-lure.eml", "real-payout-lure.eml"):
        shutil.copy(demo / name, folder / name)
    resp = c.post("/api/v1/mail/connections", headers=ha, json={
        "provider": "mock", "name": "Local test mailbox", "mailbox": "security@alpha.test",
        "quarantine": True, "config": {"folder": str(folder)}})
    assert resp.status_code == 201, resp.text
    conn = resp.json()["connection"]
    assert "config" not in conn and "config_enc" not in conn
    listed = c.get("/api/v1/mail/connections", headers=ha).json()["connections"]
    assert len(listed) == 1 and listed[0]["mailbox"] == "security@alpha.test"
    assert c.get("/api/v1/mail/connections", headers=hb).json()["connections"] == []
    scan = c.post(f"/api/v1/mail/connections/{conn['id']}/scan", headers=ha, json={"limit": 10})
    assert scan.status_code == 200, scan.text
    data = scan.json()
    assert data["counts"]["scanned"] == 3
    assert data["counts"]["hold"] == 1 and data["counts"]["check"] == 2 and data["counts"]["ok"] == 0
    assert data["counts"]["quarantined"] == 1
    verdicts = {i["message_id"]: i["verdict"] for i in data["items"]}
    assert verdicts["real-cloud-suspension.eml"] == "HOLD"
    assert (folder / "quarantine" / "real-cloud-suspension.eml").is_file()
    assert not (folder / "real-cloud-suspension.eml").exists()
    # Org A sees scans and alerts; Org B cannot see them or scan A's connection.
    scans_a = c.get("/api/v1/mail/scans", headers=ha).json()["scans"]
    assert len(scans_a) == 3
    assert c.get("/api/v1/mail/scans", headers=hb).json()["scans"] == []
    alerts_a = c.get("/api/v1/alerts", headers=ha).json()["alerts"]
    assert len(alerts_a) == 3
    assert c.get("/api/v1/alerts", headers=hb).json()["alerts"] == []
    assert c.post(f"/api/v1/mail/connections/{conn['id']}/scan", headers=hb, json={"limit": 5}).status_code == 404
    assert c.delete(f"/api/v1/mail/connections/{conn['id']}", headers=hb).status_code == 404
    audit_a = c.get("/api/v1/audit", headers=ha).json()["audit"]
    assert any(x["action"] == "mail.scan.finished" for x in audit_a)
    assert not any("client_secret" in str(x) or "private_key" in str(x) for x in audit_a)


def test_dashboard_served(platform):
    c = platform["client"]
    for path in ("/", "/dashboard"):
        r = c.get(path)
        assert r.status_code == 200, r.text
        assert "Hold Platform" in r.text and 'id="loginBtn"' in r.text
        assert "/api/v1/auth/login" in r.text and "/api/v1/enrollment-tokens" in r.text
        assert 'id="enrollLabel" type="text"' in r.text
        assert "grid-template-columns:repeat(4,minmax(0,1fr))" in r.text
    assert c.get("/api/v1/summary").status_code == 401


def test_parsers_for_security_sources():
    from hold_platform import integrations as ig
    w = ig.parse_wazuh({"rule": {"level": 12, "description": "Multiple login failures", "id": "5712"},
                        "agent": {"name": "finance-pc"}, "data": {"srcip": "10.0.0.8"},
                        "full_log": "Dec 16 sshd: failed password for root"})
    assert len(w) == 1 and w[0]["severity"] == "critical" and "Multiple login failures" in w[0]["title"]
    s = ig.parse_suricata([{"event_type": "alert", "alert": {"signature": "ET MALWARE C2", "severity": 1, "signature_id": 2024},
                            "src_ip": "192.168.1.5", "dest_ip": "203.0.113.9"},
                           {"event_type": "netflow", "src_ip": "192.168.1.5"}])
    assert len(s) == 1 and s[0]["severity"] == "high" and "192.168.1.5" in s[0]["body"]
    z = ig.parse_zeek({"notice": "Scan::Port_Scan", "src": "10.0.0.7", "dst": "10.0.0.1", "severity": "high"})
    assert len(z) == 1 and z[0]["severity"] == "high" and "Port_Scan" in z[0]["title"]
    v = ig.parse_velociraptor({"artifact": "Windows.Memory.Lsass", "client_id": "C.abc", "summary": "mimikatz dump detected"})
    assert len(v) == 1 and v[0]["severity"] == "critical"
    assert ig.parse_velociraptor({"artifact": "Windows.System.Info", "client_id": "C.abc", "summary": "uptime 4 days"}) == []
    o = ig.parse_opensearch({"hits": {"hits": [{"_source": {"title": "Suspicious process", "severity": "high", "host": "srv-1"}}]}})
    assert len(o) == 1 and o[0]["title"] == "Suspicious process" and o[0]["severity"] == "high"


def test_integration_ingest_alerts_and_isolation(platform, monkeypatch):
    c, ha, hb = platform["client"], platform["ha"], platform["hb"]
    r = c.post("/api/v1/integrations", headers=ha, json={"name": "Wazuh manager", "kind": "wazuh"})
    assert r.status_code == 201, r.text
    it = r.json()["integration"]
    assert it["token"].startswith("hx_int_")
    url = "/api/v1/integrations/" + it["id"] + "/ingest"
    # wrong token or wrong integration id refused
    assert c.post(url, headers={"Authorization": "Bearer hx_int_wrong"}, json={}).status_code == 401
    assert c.post(url.replace(it["id"], "int_other"), headers={"Authorization": "Bearer " + it["token"]}, json={}).status_code == 403
    alert = {"rule": {"level": 13, "description": "Brute force root login", "id": "5712"},
             "agent": {"name": "finance-pc"}, "data": {"srcip": "198.51.100.7"}}
    r = c.post(url, headers={"Authorization": "Bearer " + it["token"]}, json=alert)
    assert r.status_code == 200 and r.json()["alerts_created"] == 1 and r.json()["received"] == 1
    alerts = c.get("/api/v1/alerts", headers=ha).json()["alerts"]
    assert len(alerts) == 1 and alerts[0]["severity"] == "critical" and "Brute force root login" in alerts[0]["title"]
    assert c.get("/api/v1/alerts", headers=hb).json()["alerts"] == []
    audit = c.get("/api/v1/audit", headers=ha).json()["audit"]
    assert any(a["action"] == "integration.events_ingested" for a in audit)
    # NDJSON posting for Suricata/Zeek batches
    r = c.post("/api/v1/integrations", headers=ha, json={"name": "Suricata sensor", "kind": "suricata"})
    suri = r.json()["integration"]
    nd = '{"event_type":"alert","alert":{"signature":"ET POLICY","severity":2}}\n{"event_type":"netflow"}\n'
    r = c.post("/api/v1/integrations/%s/ingest" % suri["id"], headers={"Authorization": "Bearer " + suri["token"], "Content-Type": "application/x-ndjson"}, content=nd)
    assert r.status_code == 200 and r.json()["received"] == 1
    # OpenSearch config validation and pull scan using a mocked response
    bad = c.post("/api/v1/integrations", headers=ha, json={"name": "Remote OS", "kind": "opensearch", "config": {"url": "http://203.0.113.10:9200"}})
    assert bad.status_code == 422
    r = c.post("/api/v1/integrations", headers=ha, json={"name": "Local OS", "kind": "opensearch",
                                                       "config": {"url": "https://opensearch.example.com", "index": "logs-*", "username": "u", "password": "p"}})
    assert r.status_code == 201, r.text
    osi = r.json()["integration"]
    from hold_platform import integrations as ig
    monkeypatch.setattr(ig, "fetch_opensearch", lambda config, limit=20: {"hits": {"hits": [
        {"_source": {"title": "OpenSearch suspicious login", "severity": "high", "host": "dc-1"}}]}})
    r = c.post("/api/v1/integrations/%s/scan" % osi["id"], headers=ha)
    assert r.status_code == 200 and r.json()["alerts_created"] == 1
    # Disabling removes the token.
    assert c.delete("/api/v1/integrations/" + it["id"], headers=ha).status_code == 200
    assert c.post(url, headers={"Authorization": "Bearer " + it["token"]}, json=alert).status_code == 401
    # Viewer cannot create or disable integrations.
    svc = platform["svc"]
    svc.create_user(platform["a"]["org_id"], platform["a"]["user_id"], "viewer@alpha.test", "Viewer", "viewer", "ViewerPass#1234")
    h = c.post("/api/v1/auth/login", json={"email": "viewer@alpha.test", "password": "ViewerPass#1234"}).json()["token"]
    hv = {"Authorization": "Bearer " + h}
    assert c.post("/api/v1/integrations", headers=hv, json={"name": "x", "kind": "wazuh"}).status_code == 403
    assert c.get("/api/v1/integrations", headers=hv).status_code == 200


def test_platform_backup_export_owner_only(platform):
    c, ha, hb = platform["client"], platform["ha"], platform["hb"]
    r = c.get("/api/v1/backup", headers=ha)
    assert r.status_code == 200
    data = r.json()
    assert data["org"]["name"] == "Alpha Ltd" and data["policy"]["version"] >= 1
    assert data["users"] and "password_hash" not in data["users"][0] and "password_salt" not in data["users"][0]
    assert any(a["action"] == "org.backup.exported" for a in data["audit"])
    assert c.get("/api/v1/backup", headers=hb).json()["org"]["name"] == "Beta Ltd"
    svc = platform["svc"]
    svc.create_user(platform["a"]["org_id"], platform["a"]["user_id"], "admin@alpha.test", "Admin", "admin", "AdminPass#1234")
    h = c.post("/api/v1/auth/login", json={"email": "admin@alpha.test", "password": "AdminPass#1234"}).json()["token"]
    assert c.get("/api/v1/backup", headers={"Authorization": "Bearer " + h}).status_code == 403


def test_dashboard_management_deletes_and_audit_pagination(platform):
    c, ha, hb = platform["client"], platform["ha"], platform["hb"]
    # A device, a report, an alert, a teammate and an integration.
    tok = c.post("/api/v1/enrollment-tokens", headers=ha, json={"label": "Delete me"}).json()["token"]
    enr = c.post("/api/v1/devices/enroll", json={"token": tok, "device_id": "delete-dev", "name": "Delete device", "platform": "linux"}).json()
    c.post("/api/v1/devices/me/reports", headers={"Authorization": "Bearer " + enr["device_token"]},
           json={"findings": [{"severity": "critical", "title": "Critical finding for delete"}]})
    alert = c.get("/api/v1/alerts", headers=ha).json()["alerts"][0]
    user = c.post("/api/v1/users", headers=ha, json={"email": "temp@alpha.test", "name": "Temp User", "role": "viewer", "password": "TempPass#12345"}).json()["user"]
    it = c.post("/api/v1/integrations", headers=ha, json={"name": "Delete hook", "kind": "webhook"}).json()["integration"]
    # Another org cannot delete these objects.
    assert c.delete("/api/v1/devices/delete-dev", headers=hb).status_code == 404
    assert c.delete(f"/api/v1/alerts/{alert['id']}", headers=hb).status_code == 404
    assert c.delete(f"/api/v1/users/{user['id']}", headers=hb).status_code == 404
    assert c.delete(f"/api/v1/integrations/{it['id']}", headers=hb).status_code == 404
    # Delete alert: gone from list, delete is audited.
    r = c.delete(f"/api/v1/alerts/{alert['id']}", headers=ha)
    assert r.status_code == 200 and r.json()["alert"]["id"] == alert["id"]
    assert c.get("/api/v1/alerts", headers=ha).json()["alerts"] == []
    # Remove device: gone from active list and its device token no longer works.
    assert c.delete("/api/v1/devices/delete-dev", headers=ha).status_code == 200
    assert c.get("/api/v1/devices", headers=ha).json()["devices"] == []
    assert c.get("/api/v1/devices/me/policy", headers={"Authorization": "Bearer " + enr["device_token"]}).status_code == 401
    # Remove teammate: cannot sign in, record stays visible as inactive; owner cannot remove self.
    assert c.delete(f"/api/v1/users/{user['id']}", headers=ha).status_code == 200
    assert c.post("/api/v1/auth/login", json={"email": "temp@alpha.test", "password": "TempPass#12345"}).status_code == 401
    users = c.get("/api/v1/users", headers=ha).json()["users"]
    assert any(u["id"] == user["id"] and u["active"] is False for u in users)
    assert c.delete(f"/api/v1/users/{platform['a']['user_id']}", headers=ha).status_code == 400
    # Delete integration: gone from active list and token stops ingesting.
    assert c.delete(f"/api/v1/integrations/{it['id']}", headers=ha).status_code == 200
    assert c.get("/api/v1/integrations", headers=ha).json()["integrations"] == []
    assert c.post(f"/api/v1/integrations/{it['id']}/ingest", headers={"Authorization": "Bearer " + it["token"]}, json={"title": "late"}).status_code == 401
    # Audit log is paginated newest first with a stable total and no overlap.
    page1 = c.get("/api/v1/audit?limit=4&offset=0", headers=ha).json()
    page2 = c.get("/api/v1/audit?limit=4&offset=4", headers=ha).json()
    assert page1["limit"] == 4 and page1["offset"] == 0 and page1["total"] == page2["total"]
    assert page1["total"] >= 12 and len(page1["audit"]) == 4 and len(page2["audit"]) == 4
    ids1 = [x["id"] for x in page1["audit"]]
    ids2 = [x["id"] for x in page2["audit"]]
    assert not set(ids1) & set(ids2)
    times = [x["created_at"] for x in page1["audit"]]
    assert times == sorted(times, reverse=True)
    actions = {x["action"] for x in c.get("/api/v1/audit?limit=100", headers=ha).json()["audit"]}
    assert {"alert.deleted", "device.removed", "user.removed", "integration.disabled"} <= actions


def test_dashboard_fonts_and_copy(platform):
    c = platform["client"]
    r = c.get("/")
    html = r.text
    assert "Audit log" in html and "pager-btns" in html and "modal-root" in html
    assert "Generic webhook" in html and "Page " in html
    assert "alert.details" not in html
    font = c.get("/platform-assets/Inter-400.woff2")
    assert font.status_code == 200 and font.headers.get("content-type") == "font/woff2"
    assert font.content[:4] == b"wOF2"
    assert c.get("/platform-assets/../api.py").status_code == 404
    assert c.get("/platform-assets/not-a-font.txt").status_code == 404

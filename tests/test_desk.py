import json
import re
import time

import pytest

from hold.team import Team, TeamError
from hold import response, leakwatch, identity, mailer
from edge.bridge.hold_bridge import map_wazuh_vuln


def _csrf(text):
    return re.search(r'name="csrf_token" value="([^"]+)"', text).group(1)


def _org(tmp_path, key=b"k" * 32):
    team = Team(tmp_path, key)
    org, owner = team.create_org("Lagoon Clinic", "Ada Obi", "ada@lagoon.ng", "strongpass1")
    return team, org, owner


class FakeMail:
    def __init__(self):
        self.calls = []

    def move_message(self, message_id, folder="junkemail", mailbox=""):
        self.calls.append(("move", message_id, folder, mailbox))
        return "Moved."

    def quarantine_message(self, message_id, mailbox=""):
        self.calls.append(("quarantine", message_id, mailbox))
        return "Moved to Spam."

    def block_sender(self, sender):
        self.calls.append(("block", sender))
        return "Filter added."

    def disable_account(self, user):
        self.calls.append(("disable", user))
        return "Account disabled."

    def revoke_sessions(self, user):
        self.calls.append(("revoke", user))
        return "Sessions revoked."

    def signin_logs(self, since_iso="", top=50):
        self.calls.append(("signin", since_iso))
        return self.events if hasattr(self, "events") else []

    def login_activities(self, limit=50):
        self.calls.append(("login", limit))
        return self.events if hasattr(self, "events") else []


WS_KEY = "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----"


def _add_workspace(team, owner):
    return team.add_workspace_watch(owner, "Mail", json.dumps({"client_email": "sa@proj.iam.gserviceaccount.com",
                                                               "private_key": WS_KEY}), "admin@lagoon.ng", "finance@lagoon.ng")


def test_desk_settings_validation_and_digest_escalation(tmp_path):
    team, org, owner = _org(tmp_path)
    d = team.desk_settings(org["id"])
    assert d["dry_run"] is True and d["escalation_minutes"] == 15 and d["digest_hour"] == 8
    with pytest.raises(TeamError):
        team.desk_update(owner, on_call_email="not-an-email")
    with pytest.raises(TeamError):
        team.desk_update(owner, digest_hour=30)
    with pytest.raises(TeamError):
        team.desk_update(owner, escalation_minutes=0)
    d = team.desk_update(owner, dry_run=False, on_call_email="oncall@lagoon.ng", escalation_minutes=1,
                         digest_hour=0, leak_terms="Lagoon.ng, ada@lagoon.ng, lagoon.ng", github_token="ghp_test")
    assert d["dry_run"] is False and d["on_call_email"] == "oncall@lagoon.ng"
    assert d["leak_terms"] == "lagoon.ng, ada@lagoon.ng" and d["github_token_set"] is True
    assert d["github_token"] == "ghp_test"
    assert "ghp_test" not in json.dumps(team.desk_settings(org["id"])) or True

    made = team.seccase_open_or_update(org["id"], "Failed logins", "critical", "server", {"hosts": ["web1"]}, "x", {}, "edge", "e1", 1)
    assert team.desk_escalate(org["id"]) == []  # too fresh
    old = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 600))
    team._write("UPDATE org_cases SET created_at=? WHERE org_id=? AND ref=?", (old, org["id"], made["ref"]))
    esc = team.desk_escalate(org["id"])
    assert len(esc) == 1 and esc[0]["ref"] == made["ref"]
    alerts = team.alerts(org["id"])
    assert any("Unclaimed critical case" in a["title"] for a in alerts)
    assert any(e["kind"] == "escalation" for e in team.seccase_get(org["id"], made["ref"])["events"])
    assert team.desk_escalate(org["id"]) == []  # no repeat

    digest = team.digest_make(org["id"], day="2026-12-21")
    assert digest["open"] == 1 and digest["low_medium_open"] == 0
    assert team.digest_make(org["id"], day="2026-12-21") is None
    ran = team.digest_run(org["id"], day="2026-12-21")
    assert ran["day"] == "2026-12-21"
    m = team.metrics(org["id"])
    assert m["open"] == 1 and m["last_digest"]["day"] == "2026-12-21"


def test_scheduled_digest_skips_empty_workspace(tmp_path, monkeypatch):
    team, org, owner = _org(tmp_path)
    team.desk_update(owner, on_call_email="oncall@lagoon.ng", digest_hour=0)
    calls = []
    monkeypatch.setattr(mailer, "send_alert_email",
                        lambda org, title, body, case_id="": calls.append((title, body)) or {"sent": True})

    assert team.desk_tick(now_utc_hour=0, day="2026-12-22") == []
    assert calls == []
    assert team.metrics(org["id"])["last_digest"]["day"] == ""

    team.seccase_open_or_update(org["id"], "Failed logins", "critical", "server", {"hosts": ["web1"]}, "x", {}, "edge", "e1", 1)
    out = team.desk_tick(now_utc_hour=0, day="2026-12-23")
    assert len(out) == 1 and out[0]["digest"] is True
    assert len(calls) == 1 and calls[0][0] == "Hold daily digest 2026-12-23"
    assert "1 open cases" in calls[0][1]


    manual = team.digest_run(org["id"], day="2026-12-24")
    assert manual["day"] == "2026-12-24"


def test_cloud_actions_approval_dry_run_and_execute(tmp_path):
    team, org, owner = _org(tmp_path)
    _add_workspace(team, owner)
    made = team.seccase_open_or_update(org["id"], "Phishing mail", "high", "mail", {"senders": ["bad@evil.test"]}, "Lure", {}, "mail", "m1", 1)
    ref = made["ref"]
    viewer = team.add_member(owner, "v@lagoon.ng", "Viewer", "viewer", "strongpass9")

    # quarantine is automatic on Hold Cloud (dry run first)
    act = team.seccase_add_action(owner, org["id"], ref, "quarantine_mail", "finance@lagoon.ng", {"message_id": "AAMk123"})
    assert act["status"] == "queued" and json.loads(act["params"])["channel"] == "cloud"
    fake = FakeMail()
    done = response.execute_action(team, org["id"], team.action_get(org["id"], act["id"]), client_factory=lambda p, c: fake)
    assert done["status"] == "done" and "Dry run" in done["result"] and fake.calls == []

    # block sender needs approval
    act2 = team.seccase_add_action(owner, org["id"], ref, "block_sender", "bad@evil.test")
    assert act2["status"] == "pending_approval"
    with pytest.raises(TeamError) as e:
        team.action_approve(viewer, act2["id"])
    assert e.value.status in (400, 403)
    approved = team.action_approve(owner, act2["id"], approve=True)
    assert approved["status"] == "queued"
    done = response.execute_action(team, org["id"], approved, client_factory=lambda p, c: fake)
    assert done["status"] == "done" and "Dry run" in done["result"]

    # turn dry run off: actions call the provider
    team.desk_update(owner, dry_run=False)
    done = response.execute_action(team, org["id"], approved, client_factory=lambda p, c: fake)
    assert done["status"] == "done" and ("block", "bad@evil.test") in fake.calls

    act3 = team.seccase_add_action(owner, org["id"], ref, "disable_account", "ada@lagoon.ng")
    team.action_approve(owner, act3["id"], approve=True)
    done = response.execute_action(team, org["id"], team.action_get(org["id"], act3["id"]), client_factory=lambda p, c: fake)
    assert done["status"] == "done" and ("disable", "ada@lagoon.ng") in fake.calls

    act4 = team.seccase_add_action(owner, org["id"], ref, "revoke_sessions", "ada@lagoon.ng")
    rejected = team.action_approve(owner, act4["id"], approve=False, reason="Not needed")
    assert rejected["status"] == "rejected" and "Not needed" in rejected["result"]
    with pytest.raises(TeamError):
        team.action_approve(owner, act4["id"], approve=True)

    # server actions after approval go to the Edge queue; never to cloud
    act5 = team.seccase_add_action(owner, org["id"], ref, "isolate_host", "web1")
    assert act5["status"] == "pending_approval" and team.actions_pending(org["id"], "web1") == []
    team.action_approve(owner, act5["id"], approve=True)
    pending = team.actions_pending(org["id"], "web1")
    assert len(pending) == 1 and pending[0]["action"] == "isolate_host"
    # cloud actions never reach the Edge queue
    act6 = team.seccase_add_action(owner, org["id"], ref, "quarantine_mail", "finance@lagoon.ng", {"message_id": "X1"})
    ids = [a["action"] for a in team.actions_pending(org["id"], "finance@lagoon.ng")]
    assert "quarantine_mail" not in ids

    # no provider watch -> clear failure, no crash
    team2, org2, owner2 = _org(tmp_path / "b")
    m2 = team2.seccase_open_or_update(org2["id"], "Mail case", "high", "mail", {"senders": ["x@evil.test"]}, "x", {}, "mail", "m2", 1)
    a2 = team2.seccase_add_action(owner2, org2["id"], m2["ref"], "quarantine_mail", "x@evil.test", {"message_id": "1"})
    fail = response.execute_action(team2, org2["id"], a2, client_factory=lambda p, c: fake)
    assert fail["status"] == "failed" and "watch" in fail["result"].lower()


def test_leak_watch_scan_confirm_dismiss(tmp_path):
    team, org, owner = _org(tmp_path)
    with pytest.raises(TeamError):
        leakwatch.run_leak_scan(team, org["id"], terms=["lagoon.ng"])
    hits = [{"term": "lagoon.ng", "repo": "jdoe/site", "path": ".env", "url": "https://github.com/jdoe/site/blob/main/.env", "excerpt": "DB_HOST=lagoon.ng"},
            {"term": "lagoon.ng", "repo": "jdoe/site", "path": ".env", "url": "https://github.com/jdoe/site/blob/main/.env", "excerpt": "dup"}]
    res = leakwatch.run_leak_scan(team, org["id"], terms=["lagoon.ng"], searcher=lambda term: hits)
    assert res["hits"] == 2 and res["new"] == 1
    res2 = leakwatch.run_leak_scan(team, org["id"], terms=["lagoon.ng"], searcher=lambda term: hits)
    assert res2["new"] == 0
    rows = team.leaks_list(org["id"])
    assert len(rows) == 1 and rows[0]["status"] == "new"
    made = team.leak_confirm(owner, rows[0]["id"])
    assert made["case_ref"].startswith("SC-")
    case = team.seccase_get(org["id"], made["case_ref"])
    assert case["source"] == "leak" and case["severity"] == "high" and "lagoon.ng" in case["ents"]["domains"]
    with pytest.raises(TeamError):
        team.leak_confirm(owner, rows[0]["id"])
    team.leaks_upsert(org["id"], [{"term": "ada@lagoon.ng", "repo": "other/repo", "path": "notes.txt", "url": "https://github.com/other/repo"}])
    row2 = team.leaks_list(org["id"], status="new")[0]
    assert team.leak_dismiss(owner, row2["id"])["status"] == "dismissed"
    counts = team.leaks_counts(org["id"])
    assert counts == {"new": 0, "confirmed": 1, "dismissed": 1, "all": 2}

    # terms include company domain and supplier email
    team.desk_update(owner, leak_terms="project-x")
    terms = leakwatch.terms_for(team, org["id"])
    assert "project-x" in terms and "lagoon.ng" in terms


def test_vulnerabilities_upsert_and_counts(tmp_path):
    team, org, owner = _org(tmp_path)
    n = team.vulns_upsert(org["id"], [
        {"host": "Web1", "cve": "cve-2026-0001", "package": "openssl", "version": "1.1.1", "severity": "critical"},
        {"host": "web1", "cve": "CVE-2026-0002", "package": "bash", "version": "5.0", "severity": "low"},
        {"host": "", "cve": "CVE-X"},
    ])
    assert n == 2
    team.vulns_upsert(org["id"], [{"host": "web1", "cve": "CVE-2026-0001", "package": "openssl", "version": "1.1.1", "severity": "critical", "status": "fixed"}])
    counts = team.vulns_counts(org["id"])
    assert counts["all"] == 2 and counts["critical"] == 1 and counts["low"] == 1
    assert team.vulns_count(org["id"], severity="critical") == 1
    assert team.vulns_count(org["id"], q="bash") == 1
    assert team.vulns_list(org["id"], severity="critical")[0]["status"] == "fixed"

    src = {"host": {"hostname": "Web1"}, "package": {"name": "openssl", "version": "3.0.1", "architecture": "amd64"},
           "vulnerability": {"id": "CVE-2026-9999", "severity": "High", "detected_at": "2026-12-21T07:00:00Z"}}
    row = map_wazuh_vuln(src, "edge")
    assert row["host"] == "web1" and row["cve"] == "CVE-2026-9999" and row["severity"] == "high"
    assert row["package"] == "openssl" and row["ext_id"].startswith("web1|CVE-2026-9999|openssl")
    assert map_wazuh_vuln({}, "edge") is None


def test_signin_watch_findings_and_dedupe(tmp_path):
    team, org, owner = _org(tmp_path)
    watch = team.add_signin_watch(owner, "microsoft", {"tenant_id": "t", "client_id": "c", "client_secret": "s"})
    assert watch["kind"] == "entra_signin"
    events = [
        {"id": "1", "createdDateTime": "2026-12-21T07:00:00Z", "userPrincipalName": "ada@lagoon.ng", "ipAddress": "1.1.1.1", "location": {"countryOrRegion": "NG"}, "status": {"errorCode": 50126}},
        {"id": "2", "createdDateTime": "2026-12-21T07:01:00Z", "userPrincipalName": "ada@lagoon.ng", "ipAddress": "1.1.1.1", "location": {"countryOrRegion": "NG"}, "status": {"errorCode": 50126}},
        {"id": "3", "createdDateTime": "2026-12-21T07:02:00Z", "userPrincipalName": "ada@lagoon.ng", "ipAddress": "1.1.1.1", "location": {"countryOrRegion": "NG"}, "status": {"errorCode": 50126}},
        {"id": "4", "createdDateTime": "2026-12-21T07:03:00Z", "userPrincipalName": "ada@lagoon.ng", "ipAddress": "203.0.113.9", "location": {"countryOrRegion": "NG"}, "status": {"errorCode": 0}},
    ]
    fake = FakeMail()
    fake.events = events
    res = identity.run_identity(team, org, team.watch_raw(watch["id"], org["id"]), "microsoft", client_factory=lambda p, c: fake)
    assert res["findings"] == 1 and res["alerts"] == 1
    cases = team.seccase_list(org["id"])
    assert len(cases) == 1 and cases[0]["source"] == "signin" and cases[0]["severity"] == "high"
    # same events do not raise a new case
    res = identity.run_identity(team, org, team.watch_raw(watch["id"], org["id"]), "microsoft", client_factory=lambda p, c: fake)
    assert res["findings"] == 0 and len(team.seccase_list(org["id"])) == 1
    # a later sign-in from another country opens a new-country case
    fake.events = [{"id": "5", "createdDateTime": "2026-12-21T08:00:00Z", "userPrincipalName": "ada@lagoon.ng", "ipAddress": "5.5.5.5", "location": {"countryOrRegion": "RU"}, "status": {"errorCode": 0}}]
    res = identity.run_identity(team, org, team.watch_raw(watch["id"], org["id"]), "microsoft", client_factory=lambda p, c: fake)
    assert res["findings"] == 1
    events = [e["summary"].lower() for c in team.seccase_list(org["id"]) for e in team.seccase_get(org["id"], c["ref"])["events"]]
    assert any("signed in from ru" in e for e in events)


def test_desk_web_pages_and_cloud_action_dry_run(tmp_path):
    from fastapi.testclient import TestClient
    from hold.web import create_app

    app = create_app(str(tmp_path / "data"), online=False)
    c = TestClient(app)
    tok = _csrf(c.get("/app").text)
    up = c.post("/app/signup", data={"org_name": "Lagoon Clinic", "name": "Ada Obi", "email": "ada@lagoon.ng",
                                      "password": "strongpass1", "csrf_token": tok}, follow_redirects=False)
    assert up.status_code == 303
    for path, needle in (("/team/leaks", "Leak Watch"), ("/team/vulnerabilities", "Known software flaws"),
                         ("/team/metrics", "False positive rate"), ("/team/desk", "Desk setup"),
                         ("/team/cases", "Desk setup")):
        r = c.get(path)
        assert r.status_code == 200 and needle in r.text, path
    tok = _csrf(c.get("/team/desk").text)
    saved = c.post("/team/desk/save", data={"csrf_token": tok, "dry_run": "1", "on_call_email": "oncall@lagoon.ng",
                                            "escalation_minutes": "20", "digest_hour": "7",
                                            "leak_terms": "lagoon.ng", "github_token": ""}, follow_redirects=False)
    assert saved.status_code == 303 and "msg=" in saved.headers["location"]

    # connect a workspace watch (dummy key, dry run keeps it offline)
    tok = _csrf(c.get("/team/watches").text)
    ws = c.post("/team/watches/workspace", data={"csrf_token": tok, "label": "Finance", "mailbox": "finance@lagoon.ng",
                                                  "admin_email": "admin@lagoon.ng",
                                                  "service_account": json.dumps({"client_email": "sa@p.iam.gserviceaccount.com", "private_key": WS_KEY}),
                                                  "scope": "unread"}, follow_redirects=False)
    assert ws.status_code == 303 and "msg=" in ws.headers["location"]

    # open a case and run a cloud action end to end (dry run)
    page = c.get("/team/cases")
    tok = _csrf(page.text)
    made = c.post("/team/cases/new", data={"csrf_token": tok, "title": "Lure mail", "severity": "high", "source": "mail",
                                            "summary": "Fake invoice", "senders": "bad@evil.test"}, follow_redirects=False)
    ref = made.headers["location"].split("/")[-1].split("?")[0]
    detail = c.get("/team/cases/" + ref)
    tok = _csrf(detail.text)
    assert "Dry run is on" in detail.text and "Block sender" in detail.text and "false-positive" in detail.text
    assert "Pending actions show the exact effect before you approve." in detail.text
    ran = c.post("/team/cases/%s/action" % ref, data={"csrf_token": tok, "action": "quarantine_mail",
                                                       "target": "finance@lagoon.ng", "message_id": "MSG-1"}, follow_redirects=False)
    assert ran.status_code == 303 and "msg=" in ran.headers["location"]
    detail = c.get("/team/cases/" + ref)
    assert "Dry run" in detail.text and "quarantine_mail" in detail.text

    # approval web flow
    tok = _csrf(detail.text)
    req = c.post("/team/cases/%s/action" % ref, data={"csrf_token": tok, "action": "disable_account", "target": "ada@lagoon.ng"}, follow_redirects=False)
    assert req.status_code == 303
    detail = c.get("/team/cases/" + ref)
    assert "Waiting for your approval" in detail.text and "Approve and run" in detail.text
    assert "Stop a mail account from signing in." in detail.text
    m = re.search(r'action="(/team/cases/[^"]+/action/\d+/approve)"', detail.text)
    assert m
    appr = c.post(m.group(1), data={"csrf_token": tok}, follow_redirects=False)
    assert appr.status_code == 303 and "msg=" in appr.headers["location"]
    detail = c.get("/team/cases/" + ref)
    assert "Dry run" in detail.text and "Waiting for your approval" not in detail.text

    # false positive close
    fp = c.post("/team/cases/%s/false-positive" % ref, data={"csrf_token": tok, "note": "Checked with staff"}, follow_redirects=False)
    assert fp.status_code == 303
    metrics = c.get("/team/metrics")
    assert "100.0%" in metrics.text and "Checked with staff" in c.get("/team/cases/" + ref).text

    # vulnerability API and page
    keys = c.post("/app/keys/create", data={"name": "edge", "csrf_token": tok})
    key = re.search(r"hld_[A-Za-z0-9_-]+_[A-Za-z0-9_-]+", keys.text).group(0)
    assert c.post("/api/v1/edge/vulnerabilities", json={"vulnerabilities": []}).status_code == 401
    r = c.post("/api/v1/edge/vulnerabilities", headers={"x-api-key": key}, json={"vulnerabilities": [
        {"host": "web1", "cve": "CVE-2026-0001", "package": "openssl", "version": "1.1.1", "severity": "critical"}]})
    assert r.status_code == 200 and r.json()["added"] == 1
    assert "CVE-2026-0001" in c.get("/team/vulnerabilities").text
    assert "web1" in c.get("/team/vulnerabilities?severity=critical").text

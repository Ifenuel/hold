import re

import pytest

from hold.team import Team, TeamError, normalize_entities, shared_entities, map_wazuh_level


def _csrf(text):
    return re.search(r'name="csrf_token" value="([^"]+)"', text).group(1)


def _org(tmp_path, key=b"s" * 32):
    team = Team(tmp_path, key)
    org, owner = team.create_org("Lagoon Clinic", "Ada Obi", "ada@lagoon.ng", "strongpass1")
    return team, org, owner


def test_case_entities_and_severity_helpers():
    assert normalize_entities({"hosts": "Web1, web2\nweb1", "users": ["Ada"], "bogus": ["x"]}) == {
        "users": ["ada"], "hosts": ["web1", "web2"], "ips": [], "senders": [], "domains": [], "phones": []}
    assert shared_entities({"hosts": ["web1"]}, {"hosts": ["WEB1"], "users": ["ada"]}) == ["hosts:web1"]
    assert shared_entities({}, {"hosts": ["web1"]}) == []
    assert map_wazuh_level(13) == "critical"
    assert map_wazuh_level(9) == "high"
    assert map_wazuh_level(5) == "medium"
    assert map_wazuh_level(2) == "low"
    assert map_wazuh_level("bad") == "low"


def test_case_open_merge_workflow_and_export(tmp_path):
    team, org, owner = _org(tmp_path)
    first = team.seccase_open_or_update(
        org["id"], "Failed logins on web1", "low", "server",
        {"hosts": ["web1"], "users": ["ada"], "ips": ["10.0.0.5"]},
        "Five failed logins.", {"rule_id": "5712"}, "edge", "ext-1", 1)
    assert first["created"] is True and re.match(r"^SC-\d{8}-[0-9A-F]{4}$", first["ref"])
    ref = first["ref"]

    # same host in another case style joins the open case and raises severity
    merged = team.seccase_open_or_update(
        org["id"], "Login from new country", "high", "server",
        {"hosts": ["WEB1"], "ips": ["203.0.113.9"]}, "Success after failures.", {}, "edge", "ext-2", 1)
    assert merged["created"] is False and merged["ref"] == ref and merged["severity"] == "high"
    assert "hosts:web1" in merged["merged_on"]
    case = team.seccase_get(org["id"], ref)
    assert case["severity"] == "high"
    assert set(case["ents"]["hosts"]) == {"web1"} and len(case["ents"]["ips"]) == 2
    assert len(case["events"]) == 2

    # duplicate external id is dropped
    dup = team.seccase_open_or_update(org["id"], "Again", "critical", "server", {"hosts": ["web1"]}, "Dup", {}, "edge", "ext-2", 1)
    assert dup["duplicate"] is True and len(team.seccase_get(org["id"], ref)["events"]) == 2

    # unrelated entity opens its own case
    other = team.seccase_open_or_update(org["id"], "Mail lure to finance", "medium", "mail", {"senders": ["bad@evil.test"]}, "Lure", {}, "edge", "ext-3", 1)
    assert other["created"] is True and other["ref"] != ref

    # closed cases do not merge new findings
    team.seccase_update(owner, ref, status="closed", owner="ada@lagoon.ng", due_at="2026-12-24")
    after = team.seccase_get(org["id"], ref)
    assert after["status"] == "closed" and after["closed_at"] and after["owner"] == "ada@lagoon.ng"
    again = team.seccase_open_or_update(org["id"], "Same host after close", "high", "server", {"hosts": ["web1"]}, "New", {}, "edge", "ext-4", 1)
    assert again["created"] is True and again["ref"] != ref

    # validation and role checks
    with pytest.raises(TeamError):
        team.seccase_update(owner, ref, owner="nobody@lagoon.ng")
    with pytest.raises(TeamError):
        team.seccase_update(owner, ref, status="weird")
    with pytest.raises(TeamError):
        team.seccase_update(owner, ref, due_at="tomorrow")
    viewer = team.add_member(owner, "v@lagoon.ng", "Viewer", "viewer", "strongpass9")
    with pytest.raises(TeamError):
        team.seccase_note(viewer, ref, "nope")
    with pytest.raises(TeamError):
        team.seccase_update(viewer, ref, status="triaged")
    team.seccase_note(owner, ref, "Called the supplier. Account is the same.")
    with pytest.raises(TeamError):
        team.seccase_note(owner, ref, "   ")

    # counts, filters and export
    counts = team.seccase_counts(org["id"])
    assert counts["closed_n"] == 1 and counts["open_n"] == 2 and counts["high_n"] == 1
    assert team.seccase_count(org["id"], status="open") == 2
    assert [c["ref"] for c in team.seccase_list(org["id"], status="closed")] == [ref]
    assert [c["ref"] for c in team.seccase_list(org["id"], owner="unassigned", severity="high")] == [again["ref"]]
    assert team.seccase_count(org["id"], q="finance") == 1
    rows = team.seccase_export(org["id"])
    assert len(rows) == 3 and {"ref", "hosts", "severity", "owner"} <= set(rows[0])


def test_agents_and_action_queue(tmp_path):
    team, org, owner = _org(tmp_path)
    agent = team.agent_heartbeat(org["id"], "EDGE-1", "web1", "ubuntu-24.04", "10.0.0.5", "1.0")
    assert agent["status"] == "online" and agent["hostname"] == "web1"
    team.agent_heartbeat(org["id"], "EDGE-1", "web1-new", "ubuntu-24.04", "10.0.0.6", "1.0")
    assert len(team.agents(org["id"])) == 1 and team.agents(org["id"])[0]["hostname"] == "web1-new"
    with pytest.raises(TeamError):
        team.agent_heartbeat(org["id"], "", "x")

    made = team.seccase_open_or_update(org["id"], "Brute force", "high", "server", {"hosts": ["web1"]}, "Many tries", {}, "edge", "ext-a", 1)
    ref = made["ref"]
    act = team.seccase_add_action(owner, org["id"], ref, "block_ip", "web1", {"ip": "203.0.113.9"})
    assert act["status"] == "queued"
    with pytest.raises(TeamError):
        team.seccase_add_action(owner, org["id"], ref, "rm_rf", "web1")
    pending = team.actions_pending(org["id"], "web1")
    assert len(pending) == 1 and pending[0]["action"] == "block_ip" and pending[0]["params_data"]["ip"] == "203.0.113.9"
    assert team.actions_pending(org["id"], "web1") == []
    done = team.action_result(org["id"], act["id"], True, "blocked for 30 minutes")
    assert done["status"] == "done"
    events = team.seccase_get(org["id"], ref)["events"]
    assert any(e["kind"] == "action_result" and "Block IP address" in e["summary"] and "done" in e["summary"] for e in events)


def test_case_web_and_edge_api(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from hold.web import create_app

    app = create_app(str(tmp_path / "data"), online=False)
    c = TestClient(app)
    r = c.get("/app")
    tok = _csrf(r.text)
    up = c.post("/app/signup", data={"org_name": "Lagoon Clinic", "name": "Ada Obi", "email": "ada@lagoon.ng",
                                      "password": "strongpass1", "csrf_token": tok}, follow_redirects=False)
    assert up.status_code == 303
    dash = c.get("/app")
    assert "/team/cases" in dash.text and "Cases" in dash.text
    page = c.get("/team/cases")
    assert page.status_code == 200 and "Security desk" in page.text and "No cases yet" in page.text
    tok = _csrf(page.text)

    # open a case by hand
    made = c.post("/team/cases/new", data={"csrf_token": tok, "title": "Suspicious call", "severity": "medium",
                                            "source": "phone", "summary": "Caller asked for a new account number.",
                                            "hosts": "", "users": "", "ips": "", "senders": "", "domains": "lagoon.ng",
                                            "phones": "+2348012345678"}, follow_redirects=False)
    assert made.status_code == 303 and made.headers["location"].startswith("/team/cases/SC-")
    ref = made.headers["location"].split("/")[-1].split("?")[0]
    detail = c.get("/team/cases/" + ref)
    assert detail.status_code == 200 and "Suspicious call" in detail.text and "lagoon.ng" in detail.text and "Timeline" in detail.text
    tok = _csrf(detail.text)

    # assign, note, queue action
    c.post(f"/team/cases/{ref}/update", data={"csrf_token": tok, "status": "triaged", "severity": "high",
                                              "owner": "ada@lagoon.ng", "due_at": "2026-12-24"}, follow_redirects=False)
    c.post(f"/team/cases/{ref}/note", data={"csrf_token": tok, "text": "Confirmed with the bank."}, follow_redirects=False)
    c.post(f"/team/cases/{ref}/action", data={"csrf_token": tok, "action": "block_ip", "target": "lagoon.ng"}, follow_redirects=False)
    detail = c.get("/team/cases/" + ref)
    assert "triaged" in detail.text and "Confirmed with the bank." in detail.text and "block_ip" in detail.text
    listing = c.get("/team/cases?status=open&severity=high")
    assert ref in listing.text and "Suspicious call" in listing.text
    csv_out = c.get("/team/cases.csv")
    assert csv_out.status_code == 200 and ref in csv_out.text and "phones" in csv_out.text.splitlines()[0]

    # API key and edge flow
    keys = c.post("/app/keys/create", data={"name": "edge", "csrf_token": tok})
    assert keys.status_code == 200
    key = re.search(r"hld_[A-Za-z0-9_-]+_[A-Za-z0-9_-]+", keys.text).group(0)

    assert c.post("/api/v1/edge/findings", json={"title": "x", "hostname": "h"}).status_code == 401
    hb = c.post("/api/v1/edge/heartbeat", headers={"x-api-key": key}, json={
        "agent_id": "EDGE-1", "hostname": "web1", "os": "ubuntu-24.04", "ip": "10.0.0.5", "version": "1.0"})
    assert hb.status_code == 200 and hb.json()["poll_seconds"] == 30
    f1 = c.post("/api/v1/edge/findings", headers={"x-api-key": key}, json={
        "agent_id": "EDGE-1", "hostname": "web1", "rule_id": "5712", "level": 9,
        "title": "Multiple failed logins", "summary": "5 failed logins then a success.",
        "entities": {"users": ["ada"], "ips": ["203.0.113.9"]}, "external_id": "al-1",
        "occurred_at": "2026-12-21T07:00:00Z"})
    assert f1.status_code == 200, f1.text
    body = f1.json()
    assert body["ok"] and body["created"] and body["severity"] == "high" and body["alerted"] is True
    assert body["case_ref"].startswith("SC-")
    f2 = c.post("/api/v1/edge/findings", headers={"x-api-key": key}, json={
        "agent_id": "EDGE-1", "hostname": "WEB1", "rule_id": "60103", "level": 13,
        "title": "Rootkit-like file change", "summary": "Binary changed in /usr/bin.",
        "entities": {"files": ["/usr/bin/sshd"]}, "external_id": "al-2"})
    assert f2.status_code == 200 and f2.json()["created"] is False and f2.json()["case_ref"] == body["case_ref"]
    assert f2.json()["severity"] == "critical"
    again = c.post("/api/v1/edge/findings", headers={"x-api-key": key}, json={
        "hostname": "web1", "title": "Multiple failed logins", "external_id": "al-1"})
    assert again.json()["duplicate"] is True
    alerts_page = c.get("/app/alerts")
    assert "Server:" in alerts_page.text and "Multiple failed logins" in alerts_page.text
    cases_page = c.get("/team/cases")
    assert "web1" in cases_page.text and "Edge sensors" in cases_page.text and "EDGE-1" in cases_page.text

    # queued action is dispatched once and result is recorded
    actions = c.get("/api/v1/edge/actions?target=lagoon.ng", headers={"x-api-key": key})
    assert actions.status_code == 200 and len(actions.json()["actions"]) == 1
    aid = actions.json()["actions"][0]["id"]
    assert c.get("/api/v1/edge/actions?target=lagoon.ng", headers={"x-api-key": key}).json()["actions"] == []
    res = c.post(f"/api/v1/edge/actions/{aid}/result", headers={"x-api-key": key}, json={"ok": True, "result": "blocked"})
    assert res.status_code == 200 and res.json()["status"] == "done"

    # another workspace can neither see the case nor use the key
    other = TestClient(app)
    r = other.get("/app")
    tok2 = _csrf(r.text)
    other.post("/app/signup", data={"org_name": "Other Co", "name": "Bola", "email": "bola@other.ng",
                                    "password": "strongpass2", "csrf_token": tok2}, follow_redirects=False)
    assert other.get("/team/cases/" + ref).status_code == 404
    assert "Suspicious call" not in other.get("/team/cases").text

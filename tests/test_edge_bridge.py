import json

import pytest

from edge.bridge import executor, hold_bridge
from edge.bridge.hold_bridge import Config, map_wazuh_alert, run_cycle


def test_map_wazuh_linux_alert():
    src = {"timestamp": "2026-12-21T07:00:00.000Z", "rule": {"id": "5712", "level": 9,
                                                              "description": "Multiple failed logins"},
           "agent": {"id": "001", "name": "web1"},
           "data": {"srcip": "203.0.113.9", "dstuser": "ada"}}
    out = map_wazuh_alert(src)
    assert out["hostname"] == "web1" and out["severity"] == "high" and out["level"] == 9
    assert out["entities"] == {"hosts": ["web1"], "users": ["ada"], "ips": ["203.0.113.9"]}
    assert "Rule 5712" in out["summary"] and "203.0.113.9" in out["summary"]
    assert out["external_id"].startswith("wazuh-")


def test_map_wazuh_windows_alert_and_bad_input():
    src = {"timestamp": "2026-12-21T07:05:00Z", "rule": {"id": "60204", "level": 13, "description": "New service created"},
           "agent": {"id": "002", "name": "SQL01"},
           "data": {"win": {"eventdata": {"targetUserName": "svc_backup", "ipAddress": "10.0.0.9"}}}}
    out = map_wazuh_alert(src)
    assert out["severity"] == "critical"
    assert "svc_backup" in out["entities"]["users"] and "10.0.0.9" in out["entities"]["ips"]
    assert map_wazuh_alert({}) is None
    assert map_wazuh_alert(None) is None


def test_executor_builds_safe_commands():
    cmd = executor.build_command("block_ip", "203.0.113.9")
    assert cmd[1:] == ["-I", "INPUT", "-s", "203.0.113.9", "-j", "DROP"]
    with pytest.raises(executor.ActionError):
        executor.build_command("block_ip", "evil.test; rm -rf /")
    assert executor.build_command("kill_process", "4242")[1:] == ["-TERM", "4242"]
    with pytest.raises(executor.ActionError):
        executor.build_command("kill_process", "1")
    assert executor.build_command("disable_user", "ada")[1:] == ["-L", "ada"]
    with pytest.raises(executor.ActionError):
        executor.build_command("disable_user", "root")
    with pytest.raises(executor.ActionError):
        executor.build_command("isolate_host", "web1")
    with pytest.raises(executor.ActionError):
        executor.build_command("drop_tables", "web1")


def test_executor_dry_run_and_runner():
    called = []

    def fake_runner(cmd, **kw):
        called.append(cmd)
        class P:
            returncode = 0
            stdout = "ok"
            stderr = ""
        return P()

    out = executor.run_action("block_ip", "203.0.113.9", dry_run=True, runner=fake_runner)
    assert out["ok"] and out["dry_run"] and called == []
    out = executor.run_action("block_ip", "203.0.113.9", dry_run=False, runner=fake_runner)
    assert out["ok"] and not out["dry_run"] and len(called) == 1
    bad = executor.run_action("kill_process", "1", dry_run=False, runner=fake_runner)
    assert bad["ok"] is False


class FakeClient:
    def __init__(self, actions=None):
        self.heartbeats = []
        self.findings = []
        self.results = []
        self.actions = actions or []

    def heartbeat(self, info):
        self.heartbeats.append(info)
        return {"ok": True}

    def send_finding(self, payload):
        self.findings.append(payload)
        return {"ok": True, "case_ref": "SC-20261221-AAAA", "created": True}

    def pending_actions(self, target):
        acts, self.actions = self.actions, []
        return acts

    def action_result(self, action_id, ok, result):
        self.results.append((action_id, ok, result))
        return {"ok": True}


def test_run_cycle_sends_once_and_runs_actions(tmp_path):
    env = {"HOLD_ORG_KEY": "hld_x", "HOLD_EDGE_HOST": "edge1", "HOLD_EDGE_STATE": str(tmp_path / "s.json")}
    cfg = Config(env)
    alerts = [{"timestamp": "2026-12-21T07:00:00Z", "rule": {"id": "5712", "level": 9, "description": "Failed logins"},
               "agent": {"name": "web1"}, "data": {"srcip": "203.0.113.9"}},
              {"timestamp": "2026-12-21T07:01:00Z", "rule": {"id": "100", "level": 3, "description": "Note"},
               "agent": {"name": "web1"}}]
    client = FakeClient(actions=[{"id": 7, "action": "block_ip", "target": "edge1", "params": {"ip": "203.0.113.9"}}])
    rep = run_cycle(cfg, client, search=lambda c, since: alerts, runner=lambda *a, **k: {"ok": True, "result": "dry run"})
    assert rep["heartbeat"] and rep["findings"] == 2 and rep["actions"] == 1 and rep["errors"] == []
    assert client.heartbeats[0]["hostname"] == "edge1"
    assert client.results == [(7, True, "dry run")]
    state = json.loads((tmp_path / "s.json").read_text())
    assert state["last_ts"] == "2026-12-21T07:01:00Z" and len(state["sent"]) == 2

    # second cycle sees the same alerts and sends nothing new
    client2 = FakeClient()
    rep2 = run_cycle(cfg, client2, search=lambda c, since: alerts, runner=lambda *a, **k: {"ok": True, "result": ""})
    assert rep2["findings"] == 0 and client2.findings == []

    # a search error is reported, not raised
    client3 = FakeClient()
    rep3 = run_cycle(cfg, client3, search=lambda c, since: (_ for _ in ()).throw(RuntimeError("wazuh down")))
    assert any("wazuh down" in e for e in rep3["errors"])

"""Hold Edge Bridge: sends grouped server findings to Hold Cloud and runs queued actions.

Runs on the company's Edge host. Talks to the Wazuh indexer on the same host and
to Hold Cloud over outbound HTTPS only. Python standard library only.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from . import executor

DEFAULT_TIMEOUT = 20
MAX_FINDINGS_PER_CYCLE = 200


class Config:
    def __init__(self, env: dict | None = None):
        env = dict(os.environ if env is None else env)
        self.hold_url = (env.get("HOLD_URL") or "https://hold-woad.vercel.app").rstrip("/")
        self.org_key = env.get("HOLD_ORG_KEY", "").strip()
        self.wazuh_url = (env.get("WAZUH_INDEXER_URL") or "https://127.0.0.1:9200").rstrip("/")
        self.wazuh_user = env.get("WAZUH_USER", "admin")
        self.wazuh_password = env.get("WAZUH_PASSWORD", "")
        self.wazuh_index = env.get("WAZUH_ALERTS_INDEX", "wazuh-alerts-*")
        self.wazuh_vuln_index = env.get("WAZUH_VULN_INDEX", "wazuh-states-vulnerabilities-*")
        default_host = os.uname().nodename if hasattr(os, "uname") else env.get("HOSTNAME", "edge-host")
        self.edge_host = (env.get("HOLD_EDGE_HOST") or default_host).strip()
        self.agent_id = (env.get("HOLD_EDGE_AGENT_ID") or ("edge-" + self.edge_host)).strip()
        self.poll_seconds = max(10, int(env.get("HOLD_EDGE_POLL_SECONDS", "30") or 30))
        self.state_file = Path(env.get("HOLD_EDGE_STATE", "/var/lib/hold-edge/state.json"))
        self.insecure_tls = (env.get("HOLD_EDGE_INSECURE_TLS", "1") or "1").strip() not in ("0", "false", "no")
        self.dry_run = (env.get("HOLD_EDGE_DRY_RUN", "1") or "1").strip() not in ("0", "false", "no")
        self.verify_hold_tls = True


def _ssl_context(cfg: Config, wazuh: bool = False) -> ssl.SSLContext:
    if wazuh and cfg.insecure_tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    return ssl.create_default_context()


def _auth_header(user: str, password: str) -> str:
    return "Basic " + base64.b64encode(("%s:%s" % (user, password)).encode("utf-8")).decode("ascii")


def _http_json(method: str, url: str, *, headers: dict | None = None, body: dict | None = None,
               context: ssl.SSLContext | None = None, timeout: int = DEFAULT_TIMEOUT) -> dict:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = {"Accept": "application/json", "User-Agent": "Hold-Edge/1.0", **(headers or {})}
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    with urllib.request.urlopen(req, timeout=timeout, context=context) as resp:
        raw = resp.read() or b"{}"
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return {}


class HoldClient:
    """Thin client for the Hold Edge API. Tests inject a fake with the same methods."""

    def __init__(self, cfg: Config):
        self.cfg = cfg

    def _call(self, method: str, path: str, body: dict | None = None) -> dict:
        return _http_json(method, self.cfg.hold_url + path, body=body,
                          headers={"X-API-Key": self.cfg.org_key}, context=ssl.create_default_context())

    def heartbeat(self, info: dict) -> dict:
        return self._call("POST", "/api/v1/edge/heartbeat", info)

    def send_finding(self, payload: dict) -> dict:
        return self._call("POST", "/api/v1/edge/findings", payload)

    def pending_actions(self, target: str) -> list[dict]:
        out = self._call("GET", "/api/v1/edge/actions?target=" + urllib.parse.quote(target))
        return list(out.get("actions") or [])

    def action_result(self, action_id: int, ok: bool, result: str) -> dict:
        return self._call("POST", "/api/v1/edge/actions/%s/result" % int(action_id), {"ok": bool(ok), "result": result})

    def send_vulnerabilities(self, rows: list[dict]) -> dict:
        return self._call("POST", "/api/v1/edge/vulnerabilities", {"vulnerabilities": rows})


def wazuh_search(cfg: Config, since_iso: str = "", size: int = MAX_FINDINGS_PER_CYCLE) -> list[dict]:
    """Pull alerts from the Wazuh indexer newer than since_iso. Returns _source dicts, oldest first."""
    query: dict = {"size": size, "sort": [{"timestamp": {"order": "asc"}}], "query": {"bool": {"must": []}}}
    if since_iso:
        query["query"]["bool"]["must"].append({"range": {"timestamp": {"gt": since_iso}}})
    else:
        query["query"]["bool"]["must"].append({"range": {"timestamp": {"gte": "now-15m"}}})
    url = "%s/%s/_search" % (cfg.wazuh_url, urllib.parse.quote(cfg.wazuh_index, safe="*,-"))
    out = _http_json("POST", url, body=query, context=_ssl_context(cfg, wazuh=True),
                     headers={"Authorization": _auth_header(cfg.wazuh_user, cfg.wazuh_password)})
    hits = ((out.get("hits") or {}).get("hits")) or []
    return [h.get("_source") or {} for h in hits if isinstance(h, dict)]


def wazuh_vulns(cfg: Config, size: int = 500) -> list[dict]:
    """Pull the vulnerability detector list from the Wazuh indexer."""
    query = {"size": size, "query": {"match_all": {}}}
    url = "%s/%s/_search" % (cfg.wazuh_url, urllib.parse.quote(cfg.wazuh_vuln_index, safe="*,-"))
    out = _http_json("POST", url, body=query, context=_ssl_context(cfg, wazuh=True),
                     headers={"Authorization": _auth_header(cfg.wazuh_user, cfg.wazuh_password)})
    hits = ((out.get("hits") or {}).get("hits")) or []
    return [h.get("_source") or {} for h in hits if isinstance(h, dict)]


def map_wazuh_vuln(src: dict, edge_host: str = "") -> dict | None:
    """Turn one Wazuh vulnerability state row into the Hold Cloud row."""
    if not isinstance(src, dict):
        return None
    host = _first(src.get("host", {}).get("hostname") if isinstance(src.get("host"), dict) else "",
                  src.get("host", {}).get("name") if isinstance(src.get("host"), dict) else "",
                  src.get("agent", {}).get("name") if isinstance(src.get("agent"), dict) else "", edge_host).lower()
    vuln = src.get("vulnerability") if isinstance(src.get("vulnerability"), dict) else {}
    pkg = src.get("package") if isinstance(src.get("package"), dict) else {}
    cve = _first(vuln.get("id"), vuln.get("cve"))
    name = _first(pkg.get("name"), src.get("package_name"))
    if not host or not (cve or name):
        return None
    sev = (_first(vuln.get("severity"), vuln.get("scanner", {}).get("vendor")) or "medium").lower()
    if sev not in ("critical", "high", "medium", "low"):
        sev = "medium"
    version = _first(pkg.get("version"), vuln.get("package", {}).get("version") if isinstance(vuln.get("package"), dict) else "")
    detected = _first(vuln.get("detected_at"), src.get("@timestamp"))
    arch = _first(pkg.get("architecture"))
    ext = "|".join(x for x in (host, cve, name, version, arch) if x)[:300]
    return {"host": host, "cve": cve, "package": name, "version": version, "severity": sev,
            "status": "open", "detected_at": detected, "ext_id": ext}


def _first(*values):
    for v in values:
        if isinstance(v, str) and v.strip():
            return v.strip()
        if isinstance(v, (int, float)) and v:
            return str(v)
    return ""


def map_wazuh_alert(src: dict, edge_host: str = "", raw_id: str = "") -> dict | None:
    """Turn one Wazuh alert into a Hold finding payload. Pure function."""
    if not isinstance(src, dict) or not src:
        return None
    rule = src.get("rule") or {}
    agent = src.get("agent") or {}
    data = src.get("data") or {}
    win = ((data.get("win") or {}).get("eventdata")) or {}
    hostname = _first(agent.get("name"), edge_host, "unknown-host")
    rule_id = _first(rule.get("id"))
    level = rule.get("level", 0)
    title = _first(rule.get("description"), rule.get("title"), ("Wazuh rule " + rule_id) if rule_id else "Wazuh alert")
    timestamp = _first(src.get("timestamp"), (src.get("@timestamp")))
    members = []
    for key in ("srcip", "dstip", "id", "ip.address"):
        val = data.get(key)
        if isinstance(val, list):
            members.extend(str(x) for x in val[:5])
        elif val:
            members.append(str(val))
    for key in ("ipAddress", "sourceIpAddress", "destinationIpAddress", "IpAddress"):
        if win.get(key):
            members.append(str(win[key]))
    ips = []
    for m in members:
        m = m.strip()
        if m and m not in ips and len(m) <= 45:
            ips.append(m)
    users = []
    for key in ("dstuser", "srcuser"):
        if data.get(key):
            users.append(str(data[key]))
    for key in ("targetUserName", "subjectUserName", "user"):
        if win.get(key):
            users.append(str(win[key]))
    users = list(dict.fromkeys(u.strip() for u in users if u and u.strip()))[:10]
    summary = title
    if rule_id:
        summary = "%s Rule %s (level %s)." % (title.rstrip("."), rule_id, level)
    if data.get("srcip"):
        summary += " Source IP %s." % data["srcip"]
    if data.get("dstuser"):
        summary += " User %s." % data["dstuser"]
    digest = hashlib.sha1(json.dumps(src, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:20]
    return {
        "agent_id": _first(agent.get("id"), edge_host),
        "hostname": hostname,
        "rule_id": rule_id,
        "level": level,
        "severity": _map_level(level),
        "title": title[:200],
        "summary": summary[:2000],
        "source": "server",
        "entities": {"hosts": [hostname], "users": users, "ips": ips[:10]},
        "occurred_at": timestamp[:40],
        "external_id": raw_id or ("wazuh-" + digest),
        "raw_ref": "wazuh:%s" % rule_id,
    }


def _map_level(level) -> str:
    try:
        n = int(level)
    except (TypeError, ValueError):
        n = 0
    if n >= 12:
        return "critical"
    if n >= 8:
        return "high"
    if n >= 5:
        return "medium"
    return "low"


def load_state(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    return {"last_ts": "", "sent": []}


def save_state(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # keep the last 500 ids so a restart does not resend the same alerts
    state["sent"] = list(state.get("sent") or [])[-500:]
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, sort_keys=True), encoding="utf-8")
    tmp.replace(path)


def run_cycle(cfg: Config, client, search=wazuh_search, runner=executor.run_action, state: dict | None = None,
              vuln_search=wazuh_vulns) -> dict:
    """One bridge pass: heartbeat, send new findings, send patch list, run queued actions."""
    report = {"heartbeat": False, "findings": 0, "cases": [], "actions": 0, "vulnerabilities": 0, "errors": []}
    info = {"agent_id": cfg.agent_id, "hostname": cfg.edge_host, "os": sys.platform, "version": "1.0"}
    try:
        client.heartbeat(info)
        report["heartbeat"] = True
    except Exception as exc:
        report["errors"].append("heartbeat: %s" % exc)
    state = state if state is not None else load_state(cfg.state_file)
    sent_ids = set(state.get("sent") or [])
    new_ts = state.get("last_ts", "")
    try:
        alerts = search(cfg, state.get("last_ts", ""))
    except Exception as exc:
        alerts = []
        report["errors"].append("wazuh: %s" % exc)
    for src in alerts:
        raw_id = ""
        if isinstance(src, dict):
            raw_id = str(src.get("id") or "")
        payload = map_wazuh_alert(src, cfg.edge_host, raw_id)
        if not payload:
            continue
        ts = payload.get("occurred_at") or ""
        if ts and ts > new_ts:
            new_ts = ts
        if payload["external_id"] in sent_ids:
            continue
        try:
            res = client.send_finding(payload)
            sent_ids.add(payload["external_id"])
            report["findings"] += 1
            if res.get("case_ref"):
                report["cases"].append(res["case_ref"])
        except Exception as exc:
            report["errors"].append("finding: %s" % exc)
    state["last_ts"] = new_ts
    state["sent"] = list(sent_ids)
    try:
        save_state(cfg.state_file, state)
    except Exception as exc:
        report["errors"].append("state: %s" % exc)
    if hasattr(client, "send_vulnerabilities"):
        try:
            rows = [map_wazuh_vuln(v, cfg.edge_host) for v in (vuln_search(cfg) or [])]
            rows = [r for r in rows if r]
            if rows:
                client.send_vulnerabilities(rows)
                report["vulnerabilities"] = len(rows)
        except Exception as exc:
            report["errors"].append("vulnerabilities: %s" % exc)
    try:
        actions = client.pending_actions(cfg.edge_host)
    except Exception as exc:
        actions = []
        report["errors"].append("actions: %s" % exc)
    for act in actions:
        aid = act.get("id")
        if not aid:
            continue
        out = runner(act.get("action", ""), act.get("target", ""), act.get("params") or {}, cfg.dry_run)
        try:
            client.action_result(int(aid), bool(out.get("ok")), str(out.get("result", "")))
        except Exception as exc:
            report["errors"].append("action result: %s" % exc)
        report["actions"] += 1
    return report


def main() -> int:
    cfg = Config()
    if not cfg.org_key:
        print("HOLD_ORG_KEY is missing. Add the workspace API key to the Edge config.", file=sys.stderr)
        return 2
    client = HoldClient(cfg)
    print("Hold Edge Bridge started. Host=%s Edge=%s Poll=%ss DryRun=%s" % (cfg.edge_host, cfg.agent_id, cfg.poll_seconds, cfg.dry_run), flush=True)
    while True:
        try:
            rep = run_cycle(cfg, client)
            if rep["findings"] or rep["actions"] or rep["errors"]:
                print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), json.dumps(rep, sort_keys=True), flush=True)
        except Exception as exc:
            print("cycle error: %s" % exc, file=sys.stderr, flush=True)
        time.sleep(cfg.poll_seconds)


if __name__ == "__main__":
    raise SystemExit(main())

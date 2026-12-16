"""Parsers and connectors for Wazuh, Velociraptor, Suricata, Zeek and OpenSearch."""
from __future__ import annotations

import json
from urllib.parse import quote

import httpx

SUPPORTED_KINDS = ("wazuh", "velociraptor", "suricata", "zeek", "opensearch", "webhook")
MAX_EVENTS_PER_POST = 50


def _sev(value, default="medium"):
    v = str(value or "").strip().lower()
    if v in ("critical", "high", "medium", "low", "info", "warning"):
        return "medium" if v == "warning" else v
    return default


def _wazuh_level(level):
    try:
        n = int(level)
    except (TypeError, ValueError):
        return "medium"
    if n >= 12:
        return "critical"
    if n >= 9:
        return "high"
    if n >= 5:
        return "medium"
    return "low"


def _one_line(value, limit=2000):
    return str(value or "").replace("\r", " ").replace("\n", " ").strip()[:limit]


def _parse_wazuh_item(item):
    if not isinstance(item, dict):
        return None
    rule = item.get("rule") if isinstance(item.get("rule"), dict) else {}
    agent = item.get("agent") if isinstance(item.get("agent"), dict) else {}
    title = rule.get("description") or item.get("description") or item.get("full_log") or "Wazuh alert"
    level = rule.get("level", item.get("level"))
    sev = _wazuh_level(level)
    agent_name = agent.get("name") or agent.get("id") or "unknown agent"
    target = agent_name
    body_bits = []
    if rule.get("id"):
        body_bits.append("Rule %s" % rule.get("id"))
    if level is not None:
        body_bits.append("Level %s" % level)
    if item.get("location"):
        body_bits.append("Location %s" % item.get("location"))
    if item.get("full_log"):
        body_bits.append(_one_line(item.get("full_log"), 1200))
    data = item.get("data")
    if isinstance(data, dict):
        body_bits.append(json.dumps(data, sort_keys=True)[:800])
    return {"source": "wazuh", "severity": sev, "title": ("Wazuh: " + _one_line(title, 180))[:300],
            "body": _one_line("; ".join(body_bits), 4000), "target": _one_line(target, 200)}


def parse_wazuh(payload):
    items = payload if isinstance(payload, list) else [payload]
    if isinstance(payload, dict) and isinstance(payload.get("alerts"), list):
        items = payload["alerts"]
    out = []
    for item in items[:MAX_EVENTS_PER_POST]:
        if isinstance(item, dict) and isinstance(item.get("_source"), dict):
            item = item["_source"]
        e = _parse_wazuh_item(item)
        if e:
            out.append(e)
    return out


def parse_suricata(payload):
    items = payload if isinstance(payload, list) else [payload]
    if isinstance(payload, dict) and isinstance(payload.get("events"), list):
        items = payload["events"]
    out = []
    for item in items[:MAX_EVENTS_PER_POST]:
        if not isinstance(item, dict):
            continue
        if item.get("event_type") not in ("alert", None):
            continue
        alert = item.get("alert") if isinstance(item.get("alert"), dict) else item
        sig = alert.get("signature") or alert.get("signature_id") or "Suricata alert"
        if item.get("event_type") is None and not (alert.get("signature") or alert.get("signature_id")):
            continue
        s = alert.get("severity")
        sev = "high" if str(s) == "1" else ("medium" if str(s) == "2" else ("low" if str(s) == "3" else _sev(s, "high")))
        if str(s) not in ("1", "2", "3") and not s:
            sev = "high"
        src = item.get("src_ip") or ""
        dst = item.get("dest_ip") or item.get("dst_ip") or ""
        bits = []
        if alert.get("category"):
            bits.append(str(alert.get("category")))
        if alert.get("signature_id"):
            bits.append("SID %s" % alert.get("signature_id"))
        if src or dst:
            bits.append("%s -> %s" % (src or "?", dst or "?"))
        if item.get("proto"):
            bits.append(str(item.get("proto")))
        out.append({"source": "suricata", "severity": sev, "title": ("Suricata: " + _one_line(sig, 180))[:300],
                    "body": _one_line("; ".join(bits), 4000), "target": _one_line("%s -> %s" % (src, dst), 200)})
    return out


def parse_zeek(payload):
    items = payload if isinstance(payload, list) else [payload]
    if isinstance(payload, dict) and isinstance(payload.get("events"), list):
        items = payload["events"]
    out = []
    for item in items[:MAX_EVENTS_PER_POST]:
        if not isinstance(item, dict):
            continue
        if item.get("event_type") and item.get("event_type") not in ("notice", "zeek"):
            continue
        msg = item.get("notice") or item.get("message") or item.get("msg") or item.get("summary")
        if not msg:
            sigs = item.get("sigs")
            if isinstance(sigs, list) and sigs:
                msg = sigs[0] if isinstance(sigs[0], str) else (sigs[0].get("sig") if isinstance(sigs[0], dict) else None)
        if not msg:
            continue
        sev = _sev(item.get("severity") or item.get("level"), "medium")
        src = item.get("src") or item.get("id.orig_h") or item.get("src_ip") or ""
        dst = item.get("dst") or item.get("id.resp_h") or item.get("dest_ip") or ""
        bits = []
        if item.get("note"):
            bits.append("Note %s" % item.get("note"))
        if src or dst:
            bits.append("%s -> %s" % (src or "?", dst or "?"))
        if item.get("uid"):
            bits.append("UID %s" % item.get("uid"))
        out.append({"source": "zeek", "severity": sev, "title": ("Zeek: " + _one_line(msg, 180))[:300],
                    "body": _one_line("; ".join(bits), 4000), "target": _one_line("%s -> %s" % (src, dst), 200)})
    return out


def parse_velociraptor(payload):
    out = []
    items = payload if isinstance(payload, list) else [payload]
    if isinstance(payload, dict) and isinstance(payload.get("hunts"), list):
        items = payload["hunts"]
    keywords = ("mimikatz", "lsass", "procdump", "net user", "whoami", "powershell", "certutil", "schtasks",
                "wmic", "psexec", "vssadmin", "remote thread", "credential", "exfil", "lateral")
    for item in items[:MAX_EVENTS_PER_POST]:
        if not isinstance(item, dict):
            continue
        text = json.dumps(item, ensure_ascii=False).lower()
        hits = [k for k in keywords if k in text]
        if not hits:
            continue
        name = item.get("artifact") or item.get("artifact_name") or (item.get("artifacts")[0] if isinstance(item.get("artifacts"), list) and item.get("artifacts") else "") or "Hunt result"
        client = item.get("client_id") or item.get("hostname") or item.get("agent") or "unknown host"
        sev = "critical" if any(k in hits for k in ("mimikatz", "lsass", "procdump")) else "high"
        detail = _one_line(item.get("summary") or item.get("message") or json.dumps(item, sort_keys=True), 1800)
        out.append({"source": "velociraptor", "severity": sev,
                    "title": ("Velociraptor: suspicious hunt result on %s" % _one_line(client, 80))[:300],
                    "body": _one_line("Artifact %s; matched %s; %s" % (_one_line(name, 120), ", ".join(hits), detail), 4000),
                    "target": _one_line(client, 200)})
    return out


def parse_opensearch(payload):
    out = []
    hits = []
    if isinstance(payload, dict):
        outer = payload.get("hits")
        if isinstance(outer, dict) and isinstance(outer.get("hits"), list):
            hits = outer["hits"]
        elif isinstance(outer, list):
            hits = outer
    elif isinstance(payload, list):
        hits = payload
    for h in hits[:MAX_EVENTS_PER_POST]:
        src = h.get("_source", h) if isinstance(h, dict) else {}
        if not isinstance(src, dict):
            continue
        rule = src.get("rule") if isinstance(src.get("rule"), dict) else {}
        title = src.get("title") or src.get("message") or src.get("signature") or rule.get("description") or src.get("event") or "OpenSearch log hit"
        sev_raw = src.get("severity") or rule.get("level") or src.get("level")
        sev = _wazuh_level(sev_raw) if str(sev_raw).isdigit() else _sev(sev_raw, "medium")
        detail = _one_line(src.get("detail") or src.get("full_log") or src.get("description") or json.dumps(src, sort_keys=True), 1800)
        target = src.get("host") or src.get("agent") or src.get("src_ip") or ""
        out.append({"source": "opensearch", "severity": sev, "title": _one_line(title, 300),
                    "body": detail, "target": _one_line(target, 200)})
    return out


def parse_webhook(payload):
    items = payload if isinstance(payload, list) else [payload]
    out = []
    for item in items[:MAX_EVENTS_PER_POST]:
        if not isinstance(item, dict):
            continue
        title = item.get("title") or item.get("message") or item.get("event") or "Webhook alert"
        sev = _sev(item.get("severity") or item.get("level"), "medium")
        out.append({"source": "webhook", "severity": sev, "title": _one_line(title, 300),
                    "body": _one_line(item.get("body") or item.get("detail") or json.dumps(item, sort_keys=True), 4000),
                    "target": _one_line(item.get("target") or item.get("host") or "", 200)})
    return out


def parse_payload(kind: str, payload) -> list[dict]:
    kind = (kind or "").lower()
    if kind == "wazuh":
        return parse_wazuh(payload)
    if kind == "suricata":
        return parse_suricata(payload)
    if kind == "zeek":
        return parse_zeek(payload)
    if kind == "velociraptor":
        return parse_velociraptor(payload)
    if kind == "opensearch":
        return parse_opensearch(payload)
    if kind == "webhook":
        return parse_webhook(payload)
    return []


def validate_opensearch_config(config: dict) -> dict:
    url = str(config.get("url") or "").strip().rstrip("/")
    if not url.startswith(("https://", "http://")):
        raise ValueError("OpenSearch URL must start with https:// or http://.")
    host = url.split("//", 1)[1].split("/", 1)[0].split(":", 1)[0].lower()
    if url.startswith("http://") and host not in ("localhost", "127.0.0.1"):
        raise ValueError("OpenSearch URL must use https://, except localhost.")
    index = str(config.get("index") or "logs-*").strip()[:120]
    query = str(config.get("query") or "*").strip()[:500]
    out = {"url": url[:500], "index": index, "query": query}
    if config.get("username"):
        out["username"] = str(config["username"])[:200]
        out["password"] = str(config.get("password") or "")[:500]
    elif config.get("api_key"):
        out["api_key"] = str(config["api_key"])[:1000]
    return out


def fetch_opensearch(config: dict, limit: int = 20):
    """Query OpenSearch/Elasticsearch over HTTPS. Returns the JSON response as data."""
    url = "%s/%s/_search?q=%s&size=%d" % (config["url"].rstrip("/"), quote(config.get("index") or "logs-*", safe="*"),
                                         quote(config.get("query") or "*", safe=""), max(1, min(int(limit), 50)))
    headers = {"Accept": "application/json"}
    auth = None
    if config.get("api_key"):
        headers["Authorization"] = "ApiKey " + config["api_key"]
    elif config.get("username"):
        auth = (config.get("username", ""), config.get("password", ""))
    resp = httpx.get(url, headers=headers, auth=auth, timeout=12.0, follow_redirects=False)
    if resp.status_code >= 400:
        raise RuntimeError("OpenSearch returned HTTP %s." % resp.status_code)
    return resp.json()

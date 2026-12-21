"""Sign-in watch: find risky sign-ins in Microsoft Entra and Google Workspace logs."""
from __future__ import annotations

from .team import TeamError


def normalize(events: list[dict], provider: str) -> list[dict]:
    """Turn provider sign-in rows into one simple list."""
    out = []
    for e in events or []:
        try:
            if provider == "microsoft":
                user = str(e.get("userPrincipalName") or e.get("userDisplayName") or "").strip().lower()
                ip = str(e.get("ipAddress") or "").strip()
                country = str(((e.get("location") or {}).get("countryOrRegion")) or "").strip().upper()
                err = (e.get("status") or {}).get("errorCode")
                ok = str(err) in ("0", "None", "")
                ts = str(e.get("createdDateTime") or "")
                eid = str(e.get("id") or "") or (user + "|" + ts + "|" + str(err))
                if not user:
                    continue
                out.append({"id": eid, "user": user, "ip": ip, "country": country, "ok": ok, "ts": ts})
            else:
                actor = e.get("actor") or {}
                user = str(actor.get("email") or "").strip().lower()
                ip = str(e.get("ipAddress") or "").strip()
                evs = e.get("events") or []
                names = [str(x.get("name") or "") for x in evs]
                name = names[0] if names else ""
                if not user or name not in ("login_success", "login_failure", "login_challenge", "suspicious_login"):
                    continue
                ok = name == "login_success"
                country = ""
                for x in evs:
                    for p in x.get("parameters") or []:
                        if str(p.get("name")) in ("login_geo_data", "location"):
                            country = str(p.get("value") or "")[:2].upper()
                        if p.get("name") == "login_failure_type":
                            country = country or ""
                ts = str(e.get("id", {}).get("time") or "")
                eid = str(e.get("id", {}).get("uniqueQualifier") or "") or (user + "|" + ts + "|" + name)
                if name == "suspicious_login":
                    out.append({"id": eid, "user": user, "ip": ip, "country": country, "ok": False, "ts": ts, "suspicious": True})
                else:
                    out.append({"id": eid, "user": user, "ip": ip, "country": country, "ok": ok, "ts": ts})
        except Exception:
            continue
    out.sort(key=lambda x: x.get("ts") or "")
    return out


def analyze(events: list[dict], provider: str, state: dict | None = None) -> tuple[list[dict], dict]:
    """Return findings and the new watch state.

    Findings: failed_then_success, new_country, many_failures, suspicious_login.
    Every run only looks at sign-ins not seen before.
    """
    state = dict(state or {})
    seen = list(state.get("seen") or [])[-500:]
    seen_set = set(seen)
    countries = dict(state.get("countries") or {})
    rows = [r for r in normalize(events, provider) if r["id"] not in seen_set]
    findings: list[dict] = []
    fails: dict[str, list[dict]] = {}
    for r in rows:
        seen.append(r["id"])
        seen_set.add(r["id"])
        u = r["user"]
        if r.get("suspicious"):
            findings.append({"kind": "suspicious_login", "user": u, "ip": r["ip"], "severity": "critical",
                             "title": "Suspicious sign-in for %s" % u, "ext": "susp:" + r["id"]})
            continue
        if not r["ok"]:
            fails.setdefault(u, []).append(r)
            continue
        # success
        prev = countries.get(u)
        if prev and r["country"] and r["country"] not in prev:
            findings.append({"kind": "new_country", "user": u, "ip": r["ip"], "severity": "high",
                             "title": "Sign-in from a new country for %s" % u,
                             "summary": "%s signed in from %s (%s). Earlier countries: %s." % (u, r["country"] or "an unknown country", r["ip"] or "no IP", ", ".join(sorted(prev))[:80]),
                             "ext": "country:%s:%s:%s" % (u, r["country"], r["id"])})
        if len(fails.get(u) or []) >= 3:
            findings.append({"kind": "failed_then_success", "user": u, "ip": r["ip"], "severity": "high",
                             "title": "Failed sign-ins then a success for %s" % u,
                             "summary": "%d failed sign-ins for %s, then a success from %s." % (len(fails[u]), u, r["ip"] or "an unknown IP"),
                             "ext": "ftsuccess:%s:%s" % (u, r["id"])})
        fails.pop(u, None)
        if r["country"]:
            countries.setdefault(u, [])
            if r["country"] not in countries[u]:
                countries[u].append(r["country"])
                countries[u] = countries[u][-8:]
    for u, lst in fails.items():
        if len(lst) >= 5:
            ips = sorted({x["ip"] for x in lst if x["ip"]})
            findings.append({"kind": "many_failures", "user": u, "ip": ips[0] if ips else "", "severity": "medium",
                             "title": "Repeated failed sign-ins for %s" % u,
                             "summary": "%d failed sign-ins for %s from %s." % (len(lst), u, ", ".join(ips[:4]) or "unknown IPs"),
                             "ext": "fails:%s:%s:%s" % (u, len(lst), lst[-1]["id"])})
    state["seen"] = seen[-500:]
    state["countries"] = countries
    return findings, state


def run_identity(team, org: dict, watch: dict, provider: str, client_factory=None) -> dict:
    cfg = watch.get("config_data") or {}
    try:
        state = __import__("json").loads(watch.get("state") or "{}")
    except Exception:
        state = {}
    if client_factory is None:
        from .mailcloud import client_for
        client = client_for(provider, cfg)
    elif isinstance(client_factory, dict):
        fn = client_factory.get(provider)
        client = fn(cfg) if fn else None
    elif callable(client_factory):
        client = client_factory(provider, cfg)
    else:
        client = client_factory
    if client is None:
        raise TeamError("No client for %s sign-in logs." % provider)
    if provider == "microsoft":
        events = client.signin_logs(since_iso=state.get("last_ts", ""), top=50)
    else:
        events = client.login_activities(limit=50)
    findings, state = analyze(events, provider, state)
    if events:
        last = max((str(e.get("createdDateTime") or "") if provider == "microsoft" else str((e.get("id") or {}).get("time") or "")) for e in events)
        if last:
            state["last_ts"] = last[:19] + "Z" if len(last) >= 19 else last
    created = 0
    alerted = 0
    for f in findings:
        made = team.seccase_open_or_update(
            org["id"], f["title"], f["severity"], "signin",
            {"users": [f["user"]], "ips": [f["ip"]] if f.get("ip") else []},
            f.get("summary") or f["title"], {"kind": f["kind"], "provider": provider},
            "signin", f["ext"], 1)
        if made.get("created"):
            created += 1
            if made.get("severity") in ("critical", "high"):
                team.add_alert(org["id"], "", "signin", made["severity"],
                               ("Sign-in: " + f["title"])[:300], (f.get("summary") or f["title"]) + " Case %s." % made["ref"])
                alerted += 1
    msg = "Checked %d sign-ins, %d new finding%s." % (len(events or []), len(findings), "" if len(findings) == 1 else "s") if events else "No new sign-ins."
    team.update_watch(watch["id"], "ok", msg, state=state)
    return {"checked": len(events or []), "findings": len(findings), "alerts": alerted}

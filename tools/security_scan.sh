#!/bin/sh
# Security tools for Hold, run together.
#   1. bandit      reads our Python for risky calls
#   2. OSV check   checks the pinned dependency against the public vulnerability database
#   3. tests       the full Hold test suite
set -e
cd "$(dirname "$0")/.."
echo "== bandit: our own code"
python3 -m bandit -q -r hold -f txt || true
echo "== pinned dependency against OSV"
python3 - <<'PY'
import json, re, urllib.request
pins = [line.strip() for line in open("requirements.txt") if "==" in line and not line.startswith("#")]
queries, names = [], []
for line in pins:
    name, version = line.split("==")[:2]
    name = re.split(r"[\[;]", name)[0].strip()
    version = version.split(";")[0].strip()
    names.append(name + "==" + version)
    queries.append({"package": {"name": name, "ecosystem": "PyPI"}, "version": version})
if not queries:
    print("No pinned packages in requirements.txt")
else:
    req = urllib.request.Request("https://api.osv.dev/v1/querybatch", data=json.dumps({"queries": queries}).encode(), headers={"content-type": "application/json"})
    results = json.load(urllib.request.urlopen(req, timeout=60)).get("results", [])
    hits = 0
    for pin, result in zip(names, results):
        for found in result.get("vulns") or []:
            hits += 1
            print("VULNERABLE", pin, found.get("id"), (found.get("summary") or "")[:80])
    print("%d pinned packages checked, %d advisories" % (len(names), hits))
PY
echo "== tests"
python3 -m pytest -q tests

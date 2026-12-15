"""Command line: hold check invoice.eml"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .service import Hold


def _print_report(r: dict) -> None:
    print()
    print("  %s  %s" % (r["verdict"], r["headline"]))
    print("  Case %s | score %s | %s" % (r.get("case_id", "-"), r["score"], r["file"] or "pasted email"))
    print("  From: %s <%s>" % (r["email"]["from_name"], r["email"]["from_addr"]))
    print("  Subject: %s" % r["email"]["subject"])
    print("  SHA-256: %s" % r["sha256"])
    for f in r["findings"]:
        print("  [%s] %s" % (f["severity"].upper(), f["title"]))
        print("      %s" % f["detail"])
        if f.get("advice"):
            print("      -> %s" % f["advice"])
    if not r["findings"]:
        print("  No red flags found.")
    print()


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="hold", description="Check an email before money leaves.")
    sub = p.add_subparsers(dest="cmd")

    c = sub.add_parser("check", help="check one or more .eml files")
    c.add_argument("files", nargs="+")
    c.add_argument("--json", action="store_true")
    c.add_argument("--offline", action="store_true")
    c.add_argument("--data-dir", default=None)

    s = sub.add_parser("suppliers", help="manage the suppliers and bank accounts you trust")
    s.add_argument("--data-dir", default=None)
    ss = s.add_subparsers(dest="action")
    sa = ss.add_parser("add")
    sa.add_argument("--name", required=True)
    sa.add_argument("--domain", default="")
    sa.add_argument("--email", default="")
    sa.add_argument("--bank", default="")
    sa.add_argument("--account", default="")
    sl = ss.add_parser("list")
    sr = ss.add_parser("remove")
    sr.add_argument("id", type=int)

    sv = sub.add_parser("serve", help="run the local web app")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8000)
    sv.add_argument("--data-dir", default=None)

    args = p.parse_args(argv)
    if args.cmd == "check":
        app = Hold(args.data_dir, online=not args.offline)
        bad = 0
        for f in args.files:
            r = app.check(Path(f).read_bytes(), Path(f).name)
            if args.json:
                print(json.dumps(r, indent=2))
            else:
                _print_report(r)
            if r["verdict"] == "HOLD":
                bad = 2
            elif r["verdict"] == "CHECK" and bad == 0:
                bad = 1
        return bad
    if args.cmd == "suppliers":
        app = Hold(args.data_dir)
        if args.action == "add":
            row = app.add_supplier(args.name, args.domain, args.email, args.bank, args.account)
            print("Saved supplier #%s: %s" % (row["id"], row["name"]))
            return 0
        if args.action == "remove":
            print("Removed." if app.delete_supplier(args.id) else "Not found.")
            return 0
        rows = app.suppliers()
        if not rows:
            print("No suppliers saved.")
        for r in rows:
            print("#%s  %s  |  %s  |  %s  |  %s" % (r["id"], r["name"], r["domain"] or "-", r["bank"] or "-", r["account"] or "-"))
        return 0
    if args.cmd == "serve":
        import uvicorn

        from .web import create_app

        app = create_app(args.data_dir)
        uvicorn.run(app, host=args.host, port=args.port)
        return 0
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Command line: hold check invoice.eml"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .filescan import scan_file_path
from .service import Hold, DailyLimitError
from .textguard import analyze_message
from .endpoint import audit_endpoint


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
    c.add_argument("--password", default="", help="password for a locked PDF or Office file (used in memory only)")
    c.add_argument("--data-dir", default=None)

    sf = sub.add_parser("scan", help="scan one file safely, including large files, images and disk images")
    sf.add_argument("path")
    sf.add_argument("--password", default="", help="password for a locked PDF or Office file")
    sf.add_argument("--offline", action="store_true", help="skip live checks when the file is an email")
    sf.add_argument("--json", action="store_true")

    s = sub.add_parser("suppliers", help="manage the suppliers and bank accounts you trust")
    s.add_argument("--data-dir", default=None)
    ss = s.add_subparsers(dest="action")
    sa = ss.add_parser("add")
    sa.add_argument("--name", required=True)
    sa.add_argument("--domain", default="")
    sa.add_argument("--email", default="")
    sa.add_argument("--bank", default="")
    sa.add_argument("--account", default="")
    sa.add_argument("--phone", default="")
    sl = ss.add_parser("list")
    sr = ss.add_parser("remove")
    sr.add_argument("id", type=int)

    vp = sub.add_parser("vault", help="patient records vault")
    vsub = vp.add_subparsers(dest="vaction")
    vu = vsub.add_parser("add-user", help="add a staff user")
    vu.add_argument("--email", required=True)
    vu.add_argument("--name", required=True)
    vu.add_argument("--role", required=True, choices=["admin", "doctor", "nurse", "reception"])
    vu.add_argument("--password", default=None)
    vu.add_argument("--data-dir", default=None)
    vsub.add_parser("users").add_argument("--data-dir", default=None)
    vsub.add_parser("verify").add_argument("--data-dir", default=None)
    vb = vsub.add_parser("backup", help="make an encrypted backup")
    vb.add_argument("--email", required=True)
    vb.add_argument("--password", required=True)
    vb.add_argument("--data-dir", default=None)
    vb.add_argument("--copy-to", default=None, help="second folder or mounted USB drive for the backup copy")

    sr = sub.add_parser("radar", help="look for domains that imitate a domain you own")
    sr.add_argument("domain")
    sr.add_argument("--json", action="store_true")

    si = sub.add_parser("suppliers-import", help="import suppliers from a CSV: name,domain,email,bank,account,phone")
    si.add_argument("file")
    si.add_argument("--data-dir", default=None)

    sw = sub.add_parser("watch", help="check unread mail over IMAP and move risky mail to Hold folders")
    sw.add_argument("--once", action="store_true")
    sw.add_argument("--limit", type=int, default=30)
    sw.add_argument("--hold-folder", default="Hold/Hold")
    sw.add_argument("--check-folder", default="Hold/Review")

    sk = sub.add_parser("kit", help="offline first-response tools: scan files, image a disk, check a private network")
    ksub = sk.add_subparsers(dest="kaction")
    ks = ksub.add_parser("scan")
    ks.add_argument("path")
    ks.add_argument("--out", default="kit-out")
    ki = ksub.add_parser("image", help="make a read-only raw bit-level disk image with SHA-256 and custody log")
    ki.add_argument("source")
    ki.add_argument("--out", default="kit-out")
    kn = ksub.add_parser("net", help="check a private network for open common ports")
    kn.add_argument("cidr")
    kn.add_argument("--out", default="kit-out")
    kn.add_argument("--ports", default="21,22,23,80,443,445,3389,5900", help="comma-separated ports")

    sg = sub.add_parser("gateway", help="run Hold as an SMTP mail gateway that blocks risky mail before delivery")
    sg.add_argument("--host", default="0.0.0.0")
    sg.add_argument("--port", type=int, default=2525)
    sg.add_argument("--upstream", default="", help="host:port of the real mail server to forward clean mail to")
    sg.add_argument("--block-check", action="store_true", help="also block CHECK messages, not only HOLD")
    sg.add_argument("--tls-cert", default="", help="PEM certificate chain for STARTTLS")
    sg.add_argument("--tls-key", default="", help="PEM private key for STARTTLS")
    sg.add_argument("--require-tls", action="store_true", help="reject mail until STARTTLS is active")
    sg.add_argument("--data-dir", default=None)

    su = sub.add_parser("guard", help="check a hospital or clinic server for weak spots")
    su.add_argument("--json", action="store_true")
    su.add_argument("--out", default="", help="write report to a .json or .pdf file")
    su.add_argument("--data-dir", default=None)
    su.add_argument("--backup-dir", action="append", default=[])
    su.add_argument("--assume-firewall", action="store_true", help="skip the firewall check when you know it is on")

    sm = sub.add_parser("message", help="check the words in an SMS or call transcript")
    sm.add_argument("text", help="message text, or - to read it from standard input")
    sm.add_argument("--kind", choices=["sms", "call"], default="sms")
    sm.add_argument("--phone", default="")
    sm.add_argument("--json", action="store_true")

    se = sub.add_parser("endpoint", help="local read-only audit of browser stores, startup items and running remote tools")
    se.add_argument("--home", default=None)
    se.add_argument("--json", action="store_true")

    sv = sub.add_parser("serve", help="run the local web app")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8000)
    sv.add_argument("--data-dir", default=None)

    args = p.parse_args(argv)
    if args.cmd == "check":
        app = Hold(args.data_dir, online=not args.offline)
        bad = 0
        for f in args.files:
            try:
                r = app.check(Path(f).read_bytes(), Path(f).name, password=getattr(args, "password", ""))
            except DailyLimitError as exc:
                print(str(exc))
                return 3
            if args.json:
                print(json.dumps(r, indent=2))
            else:
                _print_report(r)
            if r["verdict"] == "HOLD":
                bad = 2
            elif r["verdict"] == "CHECK" and bad == 0:
                bad = 1
        return bad
    if args.cmd == "scan":
        pth = Path(args.path)
        if pth.suffix.lower() in (".eml", ".msg") and pth.is_file():
            try:
                email_app = Hold(getattr(args, "data_dir", None), online=not args.offline)
                r = email_app.check(pth.read_bytes(), pth.name, subject="", password=args.password)
            except Exception as exc:
                print("Scan failed: %s" % exc)
                return 2
            if args.json:
                print(json.dumps(r, indent=2))
            else:
                _print_report(r)
            return 2 if r["verdict"] == "HOLD" else (1 if r["verdict"] == "CHECK" else 0)
        try:
            rec = scan_file_path(args.path, password=args.password)
        except Exception as exc:
            print("Scan failed: %s" % exc)
            return 2
        if args.json:
            print(json.dumps(rec, indent=2))
        else:
            print()
            print("  %s  %s" % (rec["verdict"], rec["name"]))
            print("  Size: %d bytes | kind: %s" % (rec["size"], rec["kind"]))
            print("  SHA-256: %s" % rec["sha256"])
            for f in rec["findings"]:
                print("  [%s] %s" % (f["severity"].upper(), f["title"]))
                print("      %s" % f["detail"])
                if f.get("advice"):
                    print("      -> %s" % f["advice"])
            for n in rec.get("notes", []):
                print("  Note: %s" % n)
            if not rec["findings"]:
                print("  No red flags found.")
            print()
        return 2 if rec["verdict"] == "HOLD" else (1 if rec["verdict"] == "CHECK" else 0)
    if args.cmd == "suppliers":
        app = Hold(args.data_dir)
        if args.action == "add":
            row = app.add_supplier(args.name, args.domain, args.email, args.bank, args.account, getattr(args, "phone", ""))
            print("Saved supplier #%s: %s" % (row["id"], row["name"]))
            return 0
        if args.action == "remove":
            print("Removed." if app.delete_supplier(args.id) else "Not found.")
            return 0
        rows = app.suppliers()
        if not rows:
            print("No suppliers saved.")
        for r in rows:
            print("#%s  %s  |  %s  |  %s  |  %s  |  %s" % (r["id"], r["name"], r["domain"] or "-", r["bank"] or "-", r["account"] or "-", r.get("phone") or "-"))
        return 0
    if args.cmd == "radar":
        from .radar import radar

        res = radar(args.domain)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print("Radar for %s — %s variants checked, %s registered lookalikes" % (res["domain"], res["checked"], len(res["found"])))
            for f in res["found"]:
                print("  %s  created %s  age %s days  %s" % (f["domain"], (f.get("created") or "?")[:10], f.get("age_days"), f.get("registrar", "")))
            if not res["found"]:
                print("  None of the variants are registered.")
        return 2 if res["found"] else 0
    if args.cmd == "suppliers-import":
        import csv

        app = Hold(args.data_dir)
        n = 0
        with open(args.file, newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                if (row.get("name") or "").strip():
                    app.add_supplier(row.get("name", ""), row.get("domain", ""), row.get("email", ""), row.get("bank", ""), row.get("account", ""), row.get("phone", ""))
                    n += 1
        print("Imported %d suppliers" % n)
        return 0
    if args.cmd == "watch":
        from .imapwatch import connect_from_env, watch_once

        conn = connect_from_env()
        out = watch_once(Hold(None), conn, limit=args.limit, hold_folder=args.hold_folder, check_folder=args.check_folder)
        print("Seen %d unread: %d HOLD, %d CHECK, %d OK" % (out["seen"], len(out["hold"]), len(out["check"]), len(out["ok"])))
        for e in out["hold"] + out["check"]:
            print("  %s %s %s — %s" % (e["verdict"], e["case_id"], e["from"], e["subject"][:60]))
        try:
            conn.logout()
        except Exception:
            pass
        return 2 if out["hold"] else (1 if out["check"] else 0)
    if args.cmd == "kit":
        from .kit import image, net_scan, scan

        if args.kaction == "scan":
            rep = scan(args.path, args.out)
            print("Kit scan %s: %d files, verdict %s" % (rep["case_id"], rep["files_scanned"], rep["verdict"]))
            print("Recovery confidence: %s" % rep["recovery"]["confidence"])
            print("Report: %s/kit-report.pdf and kit-report.json" % args.out)
            return 2 if rep["verdict"] == "HOLD" else (1 if rep["verdict"] == "CHECK" else 0)
        if args.kaction == "image":
            rep = image(args.source, args.out)
            print("Disk image %s: %d bytes, sha256 %s" % (rep["case_id"], rep["bytes"], rep["sha256"]))
            print("Image: %s" % rep["image"])
            print("Report: %s/kit-image.pdf and kit-image.json" % args.out)
            return 0
        if args.kaction == "net":
            rep = net_scan(args.cidr, args.out, ports=args.ports)
            print("Network check %s: %d hosts, verdict %s" % (rep["case_id"], rep["hosts_checked"], rep["verdict"]))
            print("Report: %s/kit-network.pdf and kit-network.json" % args.out)
            return 2 if rep["verdict"] == "HOLD" else (1 if rep["verdict"] == "CHECK" else 0)
        print("Use: hold kit scan PATH --out OUTDIR | hold kit image SOURCE --out OUTDIR | hold kit net CIDR --out OUTDIR")
        return 0
    if args.cmd == "gateway":
        from .gateway import HoldGateway

        up_host, up_port = "", 25
        if args.upstream:
            if ":" in args.upstream:
                up_host, port_text = args.upstream.rsplit(":", 1)
                up_port = int(port_text)
            else:
                up_host = args.upstream
        gw = HoldGateway(Hold(args.data_dir), upstream_host=up_host, upstream_port=up_port,
                         block_check=args.block_check, tls_cert=args.tls_cert, tls_key=args.tls_key,
                         require_tls=args.require_tls)
        gw.run(args.host, args.port)
        return 0
    if args.cmd == "guard":
        from . import guard

        return guard.main_cli(args)
    if args.cmd == "vault":
        import getpass

        from .vault import Vault, VaultError

        v = Vault(args.data_dir)
        try:
            if args.vaction == "add-user":
                pw = args.password or getpass.getpass("Password: ")
                u = v.create_user(args.email, args.name, args.role, pw)
                print("Added %s (%s)" % (u["email"], u["role"]))
            elif args.vaction == "users":
                for u in v.users():
                    print("%s  |  %s  |  %s" % (u["email"], u["name"], u["role"]))
            elif args.vaction == "verify":
                c = v.verify_audit()
                print("chain %s, %s entries" % ("valid" if c["ok"] else "BROKEN", c["entries"]))
                return 0 if c["ok"] else 1
            elif args.vaction == "backup":
                actor = v.auth(args.email, args.password)
                if not actor:
                    print("Wrong email or password.")
                    return 1
                info = v.backup(actor, copy_dir=args.copy_to)
                print("Backup written: %s (%s bytes)" % (info["file"], info["bytes"]))
                if info.get("copied_to"):
                    print("Copy written: %s" % info["copied_to"])
            else:
                vp.print_help()
        except VaultError as exc:
            print("Error: %s" % exc)
            return 1
        return 0
    if args.cmd == "message":
        import sys
        raw = sys.stdin.read() if args.text == "-" else args.text
        r = analyze_message(raw, kind=args.kind, phone=args.phone)
        if args.json:
            print(json.dumps(r, indent=2))
        else:
            print()
            print("  %s" % r["verdict"])
            for f in r["findings"]:
                print("  [%s] %s" % (f["severity"].upper(), f["title"]))
                print("      %s" % f["detail"])
                print("      -> %s" % f["advice"])
            if r.get("caller_note"):
                print("  Note: %s" % r["caller_note"])
            print("  AI style: %s (%s)" % (r["ai_style"]["level"], r["ai_style"]["note"]))
            if not r["findings"]:
                print("  No known scam sign found. This does not prove the message is safe.")
            print()
        return 2 if r["verdict"] == "HOLD" else (1 if r["verdict"] == "CHECK" else 0)
    if args.cmd == "endpoint":
        r = audit_endpoint(home=args.home)
        if args.json:
            print(json.dumps(r, indent=2))
        else:
            print()
            print("  %s  endpoint audit" % r["verdict"])
            print("  Browser or password stores found: %d" % len(r["stores"]))
            for s0 in r["stores"][:14]:
                print("    %s%s" % (s0["path"], "  [readable by other users]" if s0["world_readable"] else ""))
            print("  Running processes checked: %d" % r["processes_checked"])
            for f in r["findings"]:
                print("  [%s] %s" % (f["severity"].upper(), f["title"]))
                print("      %s" % f["detail"])
                print("      -> %s" % f["advice"])
            if not r["findings"]:
                print("  No exposed store, risky startup item or remote tool found.")
            print("  Note: %s" % r["note"])
            print()
        return 2 if r["verdict"] == "HOLD" else (1 if r["verdict"] == "CHECK" else 0)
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

#!/usr/bin/env python3
"""GuardUG command line.

  python cli.py demo                                  # sample report, no network
  python cli.py auth --client "Sunrise School" --by "Jane Doe" --role Headmaster \
        --ref "FORM-001" --date 2026-12-01 --domains sunrise.ac.ug
  python cli.py scan sunrise.ac.ug                    # passive checks only
  python cli.py scan sunrise.ac.ug --pdf reports/sunrise.pdf   # active checks run if authorization is on record
  python cli.py history sunrise.ac.ug
"""
import argparse
import os
import sys

from guard import consent, scoring, storage, store
from guard.demo import demo_result
from guard.report.pdf_report import build_report
from guard.scanner import scan

db = store.get_store()   # Supabase if SUPABASE_* env vars are set, otherwise local SQLite
CONSULTANT = os.environ.get("GUARDUG_COMPANY", "Your Security Company")
CONTACT = os.environ.get("GUARDUG_CONTACT", "your@email.com | +256 7XX XXX XXX")


def _find_auth(host):
    for a in db.list_authorizations():
        ok, _ = consent.is_valid(a, host)
        if ok:
            return a
    return None


def _print(result):
    print(f"\n{result.domain}: overall risk {result.rating.upper()}, score {result.score}/100")
    for f in result.findings:
        print(f"  [{f.severity:<8}] {f.title}")
    print("\nChecks:")
    for c in result.checks:
        print(f"  {c['status']:<8} {c['name']} {c['note']}")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="guardug")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan a domain")
    s.add_argument("target")
    s.add_argument("--client", default="")
    s.add_argument("--pdf", help="write PDF report to this path")
    s.add_argument("--lab", action="store_true", help="allow private/localhost targets (YOUR lab only)")
    s.add_argument("--ip", help="origin server IP for the port check when the site is behind a CDN")
    s.add_argument("--http-port", type=int, help="override HTTP port (lab only)")
    s.add_argument("--offline", action="store_true", help="skip OSV/NVD lookups")
    s.add_argument("--no-save", action="store_true")

    a = sub.add_parser("auth", help="record written client authorization")
    a.add_argument("--client", required=True)
    a.add_argument("--by", required=True, help="person who signed")
    a.add_argument("--role", default="")
    a.add_argument("--ref", required=True, help="signed form number or email reference")
    a.add_argument("--date", required=True, help="YYYY-MM-DD")
    a.add_argument("--domains", required=True, nargs="+")

    h = sub.add_parser("history", help="past scans")
    h.add_argument("domain", nargs="?")
    sub.add_parser("demo", help="generate sample report")

    args = ap.parse_args(argv)

    if args.cmd == "demo":
        os.makedirs("reports", exist_ok=True)
        r, prev = demo_result(), demo_result(previous=True)
        build_report(r, "reports/sample_report.pdf", delta=storage.diff(prev, r), consultant=CONSULTANT, contact=CONTACT)
        print("Wrote reports/sample_report.pdf")
    elif args.cmd == "auth":
        auth = consent.Authorization(args.client, args.by, args.role, args.ref, args.date, args.domains)
        ok, why = consent.is_valid(auth, args.domains[0])
        if not ok:
            sys.exit(f"Not saved: {why}")
        db.save_authorization(auth)
        print("Authorization saved. Active checks are now allowed for:", ", ".join(args.domains))
    elif args.cmd == "history":
        for row in db.list_scans(args.domain):
            print(f"#{row['id']:<4} {row['scanned_at'][:16]}  {row['domain']:<30} {row['rating']:<9} {row['score']}")
    elif args.cmd == "scan":
        from guard.target import split_target
        host = split_target(args.target)[0]
        auth = _find_auth(host)
        print("Active checks:", "ENABLED (lab mode or authorization on file)" if auth or args.lab else
              "disabled (no valid written authorization recorded for this domain)")
        res = scan(args.target, client=args.client, auth=auth, lab=args.lab, ip_override=args.ip,
                   online=not args.offline, http_port=args.http_port, progress=lambda n, st: print(f"  - {n}: {st}"))
        prev = db.previous_scan(res.domain)
        if not args.no_save:
            db.save_scan(res)
        _print(res)
        if args.pdf:
            os.makedirs(os.path.dirname(os.path.abspath(args.pdf)), exist_ok=True)
            build_report(res, args.pdf, delta=storage.diff(prev, res), consultant=CONSULTANT, contact=CONTACT)
            print("\nPDF written to", args.pdf)


if __name__ == "__main__":
    main()

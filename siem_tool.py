#!/usr/bin/env python3
"""Mini SIEM — command-line interface.

Defensive only: analyze log files you own or have permission to read.
"""
import argparse
import sys
from pathlib import Path

import analyzer
import db as dbmod
from loggen import generate_auth_log, generate_windows_log


def cmd_generate(args):
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    auth = generate_auth_log(seed=args.seed, path=out / "auth.log")
    win = generate_windows_log(seed=args.seed, path=out / "windows_events.log")
    print(f"Wrote {out / 'auth.log'} ({auth.count(chr(10))} lines)")
    print(f"Wrote {out / 'windows_events.log'} ({win.count(chr(10))} lines)")


def cmd_ingest(args):
    total_events = 0
    total_new = 0
    for path in args.files:
        events, alerts = analyzer.analyze_file(path)
        new = dbmod.save_alerts(alerts)
        total_events += len(events)
        total_new += new
        print(f"{path}: {len(events)} events parsed, {len(alerts)} alerts "
              f"({new} new saved)")
    print(f"Total: {total_events} events, {total_new} new alerts saved.")


def cmd_alerts(args):
    alerts = dbmod.list_alerts(severity=args.severity, alert_type=args.type,
                               status=args.status)
    if not alerts:
        print("No alerts match.")
        return
    for a in alerts:
        print(f"[{a['id']}] {a['severity']:6} {a['type']:13} {a['title']} "
              f"(x{a['count']}, {a['first_seen']}) [{a['status']}]")


def cmd_stats(_args):
    s = dbmod.stats()
    print(f"Total alerts: {s['total']}  (open: {s['open']})")
    print("By severity:", dict(s["by_severity"]) or "—")
    print("By type:    ", dict(s["by_type"]) or "—")


def cmd_report(args):
    alerts = dbmod.list_alerts()
    md = analyzer.render_report_markdown(alerts, source_name="siem.db")
    if args.output:
        Path(args.output).write_text(md, encoding="utf-8")
        print(f"Report written to {args.output}")
    else:
        print(md)


def cmd_status(args):
    n = dbmod.set_status(args.id, args.status)
    print("Updated." if n else f"No alert with id {args.id}.")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Mini SIEM Log Analyzer")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("generate", help="Create demo logs in a folder")
    p.add_argument("--out", default="sample_logs")
    p.add_argument("--seed", type=int, default=42)
    p.set_defaults(func=cmd_generate)

    p = sub.add_parser("ingest", help="Analyze log file(s) and save alerts")
    p.add_argument("files", nargs="+")
    p.set_defaults(func=cmd_ingest)

    p = sub.add_parser("alerts", help="List saved alerts")
    p.add_argument("--severity", choices=["LOW", "MEDIUM", "HIGH"])
    p.add_argument("--type", dest="type")
    p.add_argument("--status",
                   choices=["open", "investigating", "resolved",
                            "false_positive"])
    p.set_defaults(func=cmd_alerts)

    p = sub.add_parser("stats", help="Show alert counts")
    p.set_defaults(func=cmd_stats)

    p = sub.add_parser("report", help="Markdown report of all alerts")
    p.add_argument("--output")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("status", help="Change an alert's status")
    p.add_argument("id", type=int)
    p.add_argument("status", choices=["open", "investigating", "resolved",
                                      "false_positive"])
    p.set_defaults(func=cmd_status)

    args = parser.parse_args(argv)
    args.func(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())

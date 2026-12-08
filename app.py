#!/usr/bin/env python3
"""Mini SIEM Log Analyzer v1 — Flask web UI.

Defensive / legal only. Only analyze log files from systems you own or have
written permission to monitor. This tool detects suspicious patterns in logs;
it contains no exploit code and no attack features.
"""
from pathlib import Path

from flask import Flask, redirect, render_template, request, url_for

import analyzer
import db as dbmod
from loggen import generate_auth_log, generate_windows_log

app = Flask(__name__)
app.secret_key = "mini-siem-local-only-change-me"

BASE = Path(__file__).parent
SAMPLE_DIR = BASE / "sample_logs"


@app.route("/", methods=["GET"])
def index():
    severity = request.args.get("severity") or None
    alert_type = request.args.get("type") or None
    status = request.args.get("status") or None
    alerts = dbmod.list_alerts(severity=severity, alert_type=alert_type,
                               status=status)
    return render_template("index.html", alerts=alerts, stats=dbmod.stats(),
                           severity=severity or "", alert_type=alert_type or "",
                           status=status or "", message=None)


@app.route("/ingest-samples", methods=["POST"])
def ingest_samples():
    SAMPLE_DIR.mkdir(exist_ok=True)
    generate_auth_log(path=SAMPLE_DIR / "auth.log")
    generate_windows_log(path=SAMPLE_DIR / "windows_events.log")
    total_new = 0
    total_events = 0
    for name in ("auth.log", "windows_events.log"):
        events, alerts = analyzer.analyze_file(SAMPLE_DIR / name)
        total_new += dbmod.save_alerts(alerts)
        total_events += len(events)
    alerts = dbmod.list_alerts()
    return render_template(
        "index.html", alerts=alerts, stats=dbmod.stats(), severity="",
        alert_type="", status="",
        message=f"Demo logs generated and ingested: {total_events} events, "
                f"{total_new} new alerts saved.")


@app.route("/ingest", methods=["POST"])
def ingest_text():
    text = request.form.get("log_text", "")
    if not text.strip():
        return redirect(url_for("index"))
    events, alerts = analyzer.analyze_text(text)
    new = dbmod.save_alerts(alerts)
    all_alerts = dbmod.list_alerts()
    return render_template(
        "index.html", alerts=all_alerts, stats=dbmod.stats(), severity="",
        alert_type="", status="",
        message=f"Pasted log analyzed: {len(events)} events, "
                f"{len(alerts)} alerts ({new} new saved).")


@app.route("/alert/<int:alert_id>", methods=["GET"])
def alert_detail(alert_id):
    alert = dbmod.get_alert(alert_id)
    if not alert:
        return "Alert not found.", 404
    return render_template("alert.html", alert=alert)


@app.route("/alert/<int:alert_id>/status", methods=["POST"])
def alert_status(alert_id):
    status = request.form.get("status", "open")
    try:
        dbmod.set_status(alert_id, status)
    except ValueError as exc:
        return str(exc), 400
    return redirect(url_for("alert_detail", alert_id=alert_id))


@app.route("/report", methods=["GET"])
def report():
    alerts = dbmod.list_alerts()
    md = analyzer.render_report_markdown(alerts, source_name="Mini SIEM (siem.db)")
    return md, 200, {
        "Content-Type": "text/markdown; charset=utf-8",
        "Content-Disposition": "attachment; filename=mini-siem-report.md",
    }


if __name__ == "__main__":
    print("Mini SIEM Log Analyzer v1 — http://127.0.0.1:3131")
    print("Defensive use only: analyze only logs you own or may monitor.")
    app.run(host="127.0.0.1", port=3131, debug=False)

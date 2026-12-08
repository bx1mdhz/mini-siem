# Mini SIEM — Log Analyzer v1

A small, defensive log analyzer for a small company: paste or ingest
Windows/Linux log lines, and it flags failed logins, brute-force attacks
(5+ failed logins from one IP in 10 minutes), new admin users and USB
device events. Alerts are stored in SQLite with a severity and a
recommended action, shown on a Flask dashboard, and exportable as a
Markdown report.

> ⚠️ **Legal warning — read this first.**
> Only analyze logs from systems **you own** or have **written permission**
> to monitor. This tool only reads log text and detects patterns — it
> contains no exploit code, no attack features, and never touches a remote
> system. All demo logs use fake TEST-NET IPs and fake usernames.

## What it detects

| Detection | Severity | Rule |
|---|---|---|
| Failed login | LOW | One failed SSH / Windows logon |
| Brute force | HIGH | 5+ failed logins from one IP within 10 minutes |
| New admin user | HIGH | User added to `sudo` (Linux) or `Administrators` (Windows) |
| USB device | MEDIUM | USB device connected (Linux kernel / Windows event 6416) |

## Run it

```bash
cd mini-siem
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
# Open http://127.0.0.1:3131
```

Click **Generate demo logs + ingest** — the bundled fake logs produce
failed logins, two brute-force bursts, two new admin users and two USB
events. Filter alerts by severity / type / status, open an alert to read
its recommended action and change its status, or download the Markdown
report.

You can also paste your own log lines in the web form, or ingest a file:

## CLI

```bash
python loggen.py --out sample_logs     # create demo logs
python siem_tool.py ingest sample_logs/auth.log sample_logs/windows_events.log
python siem_tool.py alerts --severity HIGH
python siem_tool.py stats
python siem_tool.py report --output report.md
python siem_tool.py status 3 resolved
```

## Files

| File | What it does |
|---|---|
| `app.py` | Flask web UI (dashboard, filters, alert detail, report) |
| `siem_tool.py` | Command-line interface |
| `analyzer.py` | Log parsing (regex) + detection rules + Markdown report |
| `db.py` | SQLite alerts store (`siem.db`) |
| `loggen.py` | Generates fake demo logs (`sample_logs/`) |
| `sample_logs/` | Bundled demo logs (auth.log, windows_events.log) |
| `templates/`, `static/` | Web UI |
| `tests/test_siem.py` | Unit tests (pytest) |

## Log formats understood

- Linux syslog / auth.log: `Dec  8 03:12:45 host sshd[1234]: Failed password for admin from 203.0.113.45 port 22 ssh2`
- Windows events: `2026-12-08 10:30:00 4625 An account failed to log on. Account Name: Administrator Source Network Address: 203.0.113.45 ...`
  (4625 failed logon, 4624 successful logon, 4720 account created,
  4732 added to Administrators, 6416 new external device)

## Test it

```bash
pip install pytest
pytest -q
```

## License

MIT — Mohamed Kadim, 2026. Defensive use only.

---

![Signature — KADIM Mohamed](static/signature.svg)

**BY: KADIM Mohamed**

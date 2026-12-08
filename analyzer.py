#!/usr/bin/env python3
"""Mini SIEM log analyzer — parse log lines and detect suspicious events.

Defensive only: reads log files you own or have permission to analyze.
Detects (with regex, no network, no exploit code):
    - failed logins (SSH / Windows logon failure)
    - brute force: 5+ failed logins from one IP within 10 minutes
    - new admin users (added to sudo / Administrators)
    - USB device events
"""
import re
from collections import defaultdict
from datetime import datetime, timedelta

BRUTE_FORCE_THRESHOLD = 5
BRUTE_FORCE_WINDOW = timedelta(minutes=10)

# --- line formats -----------------------------------------------------------
SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) "
    r"(?P<time>\d{2}:\d{2}:\d{2}) (?P<host>\S+) (?P<proc>[^:]+): (?P<msg>.*)$"
)
WIN_RE = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2}) (?P<time>\d{2}:\d{2}:\d{2}) "
    r"(?P<event>\d{4}) (?P<msg>.*)$"
)

# --- event patterns ---------------------------------------------------------
FAILED_SSH_RE = re.compile(
    r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)"
)
ACCEPTED_SSH_RE = re.compile(
    r"Accepted (?:password|publickey) for (\S+) from (\d+\.\d+\.\d+\.\d+)"
)
USERADD_RE = re.compile(r"new user:\s*name=(\S+)", re.IGNORECASE)
SUDO_GROUP_RE = re.compile(
    r"add ['\"](\S+)['\"] to group ['\"]sudo['\"]", re.IGNORECASE
)
USB_LINUX_RE = re.compile(
    r"New USB device found.*Product:\s*(.+?)\s*$", re.IGNORECASE
)
USB_STORAGE_RE = re.compile(r"usb-storage.*?:\s*(.+)$", re.IGNORECASE)

# Windows events: 4625 failed logon, 4624 successful logon,
# 4720 account created, 4732 added to Administrators, 6416 new external device.
WIN_FAILED_RE = re.compile(
    r"Account Name:\s*(\S+).*?Source Network Address:\s*(\d+\.\d+\.\d+\.\d+)",
    re.IGNORECASE | re.DOTALL,
)
WIN_SUCCESS_RE = re.compile(
    r"Account Name:\s*(\S+).*?Source Network Address:\s*(\d+\.\d+\.\d+\.\d+)",
    re.IGNORECASE | re.DOTALL,
)
WIN_USER_CREATED_RE = re.compile(r"Account Name:\s*(\S+)", re.IGNORECASE)
WIN_ADMIN_GROUP_RE = re.compile(
    r"Group:\s*Administrators.*?Member:\s*(\S+)", re.IGNORECASE | re.DOTALL
)
WIN_USB_RE = re.compile(r"Device:\s*(.+?)\s*$", re.IGNORECASE)

_MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}

RECOMMENDED_ACTIONS = {
    "failed_login": "Check if the account is real; if the IP is unknown, "
                   "block it at the firewall and force a password reset.",
    "brute_force": "Block the source IP immediately, check for successful "
                   "logins from it, and enable fail2ban / account lockout.",
    "new_admin": "Verify who created this admin account. If it was not you, "
                 "disable it now and investigate how it was created.",
    "usb_device": "Check who plugged in this device and scan it for malware "
                  "before it is used on company computers.",
}


def _parse_syslog_ts(mon, day, time_str, year=None):
    year = year or datetime.now().year
    return datetime(year, _MONTHS[mon], int(day),
                    *map(int, time_str.split(":")))


def parse_line(line):
    """Parse one log line into an event dict, or None if unrecognized.

    Event dict keys: ts (datetime), source ('linux'|'windows'),
    kind ('failed_login'|'success_login'|'new_admin'|'usb'|'other'),
    user, ip, detail, raw.
    """
    line = line.rstrip("\n")
    if not line.strip():
        return None

    m = SYSLOG_RE.match(line)
    if m:
        ts = _parse_syslog_ts(m.group("mon"), m.group("day"), m.group("time"))
        msg = m.group("msg")
        proc = m.group("proc")
        return _classify_linux(ts, msg, proc, line)

    m = WIN_RE.match(line)
    if m:
        ts = datetime.strptime(
            m.group("date") + " " + m.group("time"), "%Y-%m-%d %H:%M:%S")
        return _classify_windows(ts, int(m.group("event")), m.group("msg"), line)

    return None


def _classify_linux(ts, msg, proc, raw):
    fm = FAILED_SSH_RE.search(msg)
    if fm:
        return {"ts": ts, "source": "linux", "kind": "failed_login",
                "user": fm.group(1), "ip": fm.group(2),
                "detail": f"Failed SSH login for user '{fm.group(1)}'",
                "raw": raw}
    am = ACCEPTED_SSH_RE.search(msg)
    if am:
        return {"ts": ts, "source": "linux", "kind": "success_login",
                "user": am.group(1), "ip": am.group(2),
                "detail": f"Successful SSH login for user '{am.group(1)}'",
                "raw": raw}
    if "useradd" in proc or USERADD_RE.search(msg):
        um = USERADD_RE.search(msg)
        user = um.group(1) if um else "unknown"
        return {"ts": ts, "source": "linux", "kind": "new_user",
                "user": user, "ip": None,
                "detail": f"New user account created: '{user}'", "raw": raw}
    sm = SUDO_GROUP_RE.search(msg)
    if sm:
        return {"ts": ts, "source": "linux", "kind": "new_admin",
                "user": sm.group(1), "ip": None,
                "detail": f"User '{sm.group(1)}' added to the sudo group",
                "raw": raw}
    usb = USB_LINUX_RE.search(msg) or USB_STORAGE_RE.search(msg)
    if usb or "New USB device" in msg:
        dev = usb.group(1).strip() if usb else msg.strip()
        return {"ts": ts, "source": "linux", "kind": "usb",
                "user": None, "ip": None,
                "detail": f"USB device connected: {dev}", "raw": raw}
    return {"ts": ts, "source": "linux", "kind": "other",
            "user": None, "ip": None, "detail": msg, "raw": raw}


def _classify_windows(ts, event_id, msg, raw):
    if event_id == 4625:
        fm = WIN_FAILED_RE.search(msg)
        user = fm.group(1) if fm else "unknown"
        ip = fm.group(2) if fm else None
        return {"ts": ts, "source": "windows", "kind": "failed_login",
                "user": user, "ip": ip,
                "detail": f"Failed Windows logon for '{user}'", "raw": raw}
    if event_id == 4624:
        fm = WIN_SUCCESS_RE.search(msg)
        user = fm.group(1) if fm else "unknown"
        ip = fm.group(2) if fm else None
        return {"ts": ts, "source": "windows", "kind": "success_login",
                "user": user, "ip": ip,
                "detail": f"Successful Windows logon for '{user}'", "raw": raw}
    if event_id == 4720:
        um = WIN_USER_CREATED_RE.search(msg)
        user = um.group(1) if um else "unknown"
        return {"ts": ts, "source": "windows", "kind": "new_user",
                "user": user, "ip": None,
                "detail": f"New Windows user account created: '{user}'",
                "raw": raw}
    if event_id == 4732:
        am = WIN_ADMIN_GROUP_RE.search(msg)
        user = am.group(1) if am else "unknown"
        return {"ts": ts, "source": "windows", "kind": "new_admin",
                "user": user, "ip": None,
                "detail": f"User '{user}' added to the Administrators group",
                "raw": raw}
    if event_id == 6416:
        um = WIN_USB_RE.search(msg)
        dev = um.group(1).strip() if um else msg.strip()
        return {"ts": ts, "source": "windows", "kind": "usb",
                "user": None, "ip": None,
                "detail": f"USB device connected: {dev}", "raw": raw}
    return {"ts": ts, "source": "windows", "kind": "other",
            "user": None, "ip": None, "detail": msg, "raw": raw}


# --- detection --------------------------------------------------------------

def detect(events):
    """Turn parsed events into alerts.

    Returns a list of alert dicts:
    type, severity, title, detail, source, ip, user,
    first_seen, last_seen, count, recommended_action.
    """
    alerts = []
    failed_by_ip = defaultdict(list)

    for ev in events:
        if ev["kind"] == "failed_login":
            if ev["ip"]:
                failed_by_ip[ev["ip"]].append(ev)
            alerts.append(_alert(
                "failed_login", "LOW",
                f"Failed login for user '{ev['user']}'",
                ev["detail"], ev, 1))
        elif ev["kind"] == "new_admin":
            alerts.append(_alert(
                "new_admin", "HIGH",
                f"New admin user: '{ev['user']}'",
                ev["detail"], ev, 1))
        elif ev["kind"] == "usb":
            alerts.append(_alert(
                "usb_device", "MEDIUM",
                "USB device connected",
                ev["detail"], ev, 1))

    # Brute force: 5+ failed logins from one IP inside a 10-minute window.
    for ip, fails in failed_by_ip.items():
        fails.sort(key=lambda e: e["ts"])
        start = 0
        for end in range(len(fails)):
            while fails[end]["ts"] - fails[start]["ts"] > BRUTE_FORCE_WINDOW:
                start += 1
            if end - start + 1 >= BRUTE_FORCE_THRESHOLD:
                window = fails[start:end + 1]
                alerts.append(_alert(
                    "brute_force", "HIGH",
                    f"Possible brute force from {ip}",
                    f"{len(window)} failed logins from {ip} within "
                    f"10 minutes (users: "
                    f"{', '.join(sorted({e['user'] for e in window}))})",
                    window[0], len(window),
                    first=window[0]["ts"], last=window[-1]["ts"]))
                # Skip past this window so one burst = one alert.
                start = end + 1
    return alerts


def _alert(alert_type, severity, title, detail, ev, count,
           first=None, last=None):
    return {
        "type": alert_type,
        "severity": severity,
        "title": title,
        "detail": detail,
        "source": ev["source"],
        "ip": ev.get("ip"),
        "user": ev.get("user"),
        "first_seen": (first or ev["ts"]).strftime("%Y-%m-%d %H:%M:%S"),
        "last_seen": (last or ev["ts"]).strftime("%Y-%m-%d %H:%M:%S"),
        "count": count,
        "recommended_action": RECOMMENDED_ACTIONS[alert_type],
    }


def analyze_text(text):
    """Parse + detect from a block of log text. Returns (events, alerts)."""
    events = []
    for line in text.splitlines():
        ev = parse_line(line)
        if ev is not None:
            events.append(ev)
    return events, detect(events)


def analyze_file(path):
    """Parse + detect from a log file path. Returns (events, alerts)."""
    with open(path, encoding="utf-8", errors="ignore") as fh:
        return analyze_text(fh.read())


def render_report_markdown(alerts, source_name="logs"):
    lines = ["# Mini SIEM — Alert Report", "",
             f"- **Source:** {source_name}",
             f"- **Alerts:** {len(alerts)}",
             f"- **Generated:** "
             f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", "",
             "| Severity | Type | Title | Count | First seen | Last seen |",
             "|---|---|---|---|---|---|"]
    for a in sorted(alerts, key=lambda x: x["first_seen"]):
        lines.append(f"| {a['severity']} | {a['type']} | {a['title']} | "
                     f"{a['count']} | {a['first_seen']} | {a['last_seen']} |")
    lines += ["", "## Recommended actions", ""]
    for a in alerts:
        lines.append(f"- **{a['title']}**: {a['recommended_action']}")
    return "\n".join(lines) + "\n"

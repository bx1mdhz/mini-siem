"""Tests for Mini SIEM Log Analyzer v1. Uses bundled demo logs only."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

import analyzer  # noqa: E402
import db as dbmod  # noqa: E402
from loggen import generate_auth_log, generate_windows_log  # noqa: E402


def test_parse_failed_ssh_login():
    ev = analyzer.parse_line(
        "Dec  8 03:12:45 shop-server sshd[1234]: Failed password for admin "
        "from 203.0.113.45 port 22 ssh2")
    assert ev is not None
    assert ev["kind"] == "failed_login"
    assert ev["user"] == "admin"
    assert ev["ip"] == "203.0.113.45"
    assert ev["source"] == "linux"


def test_parse_failed_ssh_invalid_user():
    ev = analyzer.parse_line(
        "Dec  8 03:12:45 shop-server sshd[1234]: Failed password for invalid "
        "user oracle from 198.51.100.23 port 51234 ssh2")
    assert ev["kind"] == "failed_login"
    assert ev["user"] == "oracle"


def test_parse_successful_ssh_login():
    ev = analyzer.parse_line(
        "Dec  8 03:12:45 shop-server sshd[1234]: Accepted password for kadim "
        "from 192.168.1.10 port 51234 ssh2")
    assert ev["kind"] == "success_login"
    assert ev["user"] == "kadim"


def test_parse_windows_failed_logon():
    ev = analyzer.parse_line(
        "2026-12-08 10:30:00 4625 An account failed to log on. "
        "Account Name: Administrator Source Network Address: 203.0.113.45 "
        "Failure Reason: Unknown user name or bad password.")
    assert ev is not None
    assert ev["kind"] == "failed_login"
    assert ev["source"] == "windows"
    assert ev["ip"] == "203.0.113.45"


def test_parse_new_admin_linux():
    ev = analyzer.parse_line(
        "Dec  8 13:10:00 shop-server usermod[8819]: add 'backup_admin' to group 'sudo'")
    assert ev["kind"] == "new_admin"
    assert ev["user"] == "backup_admin"


def test_parse_new_admin_windows():
    ev = analyzer.parse_line(
        "2026-12-08 12:00:00 4732 A member was added to a security-enabled "
        "local group. Group: Administrators Member: temp_admin")
    assert ev["kind"] == "new_admin"
    assert ev["user"] == "temp_admin"


def test_parse_usb_linux():
    ev = analyzer.parse_line(
        "Dec  8 13:32:00 shop-server kernel: usb 1-2: New USB device found, "
        "idVendor=0951, idProduct=1666, Product: DataTraveler 3.0")
    assert ev["kind"] == "usb"
    assert "DataTraveler" in ev["detail"]


def test_parse_usb_windows():
    ev = analyzer.parse_line(
        "2026-12-08 13:15:00 6416 A new external device was recognized. "
        "Device: USB Mass Storage Device (Kingston DataTraveler)")
    assert ev["kind"] == "usb"


def test_parse_unknown_line_returns_none():
    assert analyzer.parse_line("not a log line at all") is None
    assert analyzer.parse_line("") is None


def test_brute_force_five_fails_in_ten_minutes():
    lines = []
    for i in range(5):
        lines.append(
            f"Dec  8 03:1{i}:00 shop-server sshd[1]: Failed password for admin "
            f"from 203.0.113.45 port 22 ssh2")
    _, alerts = analyzer.analyze_text("\n".join(lines))
    brute = [a for a in alerts if a["type"] == "brute_force"]
    assert len(brute) == 1
    assert brute[0]["severity"] == "HIGH"
    assert brute[0]["count"] == 5


def test_four_fails_is_not_brute_force():
    lines = []
    for i in range(4):
        lines.append(
            f"Dec  8 03:1{i}:00 shop-server sshd[1]: Failed password for admin "
            f"from 203.0.113.45 port 22 ssh2")
    _, alerts = analyzer.analyze_text("\n".join(lines))
    assert not [a for a in alerts if a["type"] == "brute_force"]


def test_five_fails_spread_over_an_hour_is_not_brute_force():
    lines = []
    for i, minute in enumerate([0, 15, 30, 45, 59]):
        lines.append(
            f"Dec  8 03:{minute:02d}:00 shop-server sshd[1]: Failed password "
            f"for admin from 203.0.113.45 port 22 ssh2")
    _, alerts = analyzer.analyze_text("\n".join(lines))
    assert not [a for a in alerts if a["type"] == "brute_force"]


def test_demo_logs_produce_expected_alerts():
    auth = generate_auth_log()
    win = generate_windows_log()
    _, alerts_a = analyzer.analyze_text(auth)
    _, alerts_w = analyzer.analyze_text(win)
    types = {a["type"] for a in alerts_a + alerts_w}
    assert "brute_force" in types
    assert "new_admin" in types
    assert "usb_device" in types
    assert "failed_login" in types
    # Two brute-force bursts in the demo logs (Linux + Windows).
    assert len([a for a in alerts_a + alerts_w
                if a["type"] == "brute_force"]) == 2
    # The 3-fail burst must not create a second Linux brute-force alert.
    assert len([a for a in alerts_a if a["type"] == "brute_force"]) == 1


def test_db_save_list_filter_and_status(tmp_path):
    db_path = tmp_path / "test.db"
    _, alerts = analyzer.analyze_text(generate_auth_log())
    n = dbmod.save_alerts(alerts, path=db_path)
    assert n == len(alerts)
    # Re-saving the same alerts inserts nothing (dedupe).
    assert dbmod.save_alerts(alerts, path=db_path) == 0
    assert len(dbmod.list_alerts(path=db_path)) == len(alerts)
    high = dbmod.list_alerts(severity="HIGH", path=db_path)
    assert high and all(a["severity"] == "HIGH" for a in high)
    first = dbmod.list_alerts(path=db_path)[0]
    assert dbmod.set_status(first["id"], "resolved", path=db_path) == 1
    assert dbmod.get_alert(first["id"], path=db_path)["status"] == "resolved"
    assert len(dbmod.list_alerts(status="open", path=db_path)) == len(alerts) - 1
    with pytest.raises(ValueError):
        dbmod.set_status(first["id"], "nope", path=db_path)


def test_db_stats(tmp_path):
    db_path = tmp_path / "test.db"
    _, alerts = analyzer.analyze_text(generate_auth_log())
    dbmod.save_alerts(alerts, path=db_path)
    s = dbmod.stats(path=db_path)
    assert s["total"] == len(alerts)
    assert s["open"] == len(alerts)
    assert s["by_severity"]["HIGH"] >= 1


def test_report_markdown_contains_alerts():
    _, alerts = analyzer.analyze_text(generate_auth_log())
    md = analyzer.render_report_markdown(alerts, source_name="demo")
    assert "# Mini SIEM" in md
    assert "brute_force" in md
    assert "203.0.113.45" in md
    assert "Recommended actions" in md


def test_flask_index_and_ingest(tmp_path, monkeypatch):
    import app as appmod
    monkeypatch.setattr(dbmod, "DB_PATH", tmp_path / "web.db")
    # app imports db as dbmod too; patch the module attribute it uses.
    monkeypatch.setattr(appmod.dbmod, "DB_PATH", tmp_path / "web.db")
    appmod.app.config["TESTING"] = True
    client = appmod.app.test_client()
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"Mini SIEM" in resp.data
    resp = client.post("/ingest-samples")
    assert resp.status_code == 200
    assert b"new alerts saved" in resp.data
    resp = client.get("/report")
    assert resp.status_code == 200
    assert b"brute_force" in resp.data

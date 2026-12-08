#!/usr/bin/env python3
"""SQLite store for Mini SIEM alerts."""
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).parent / "siem.db"


def get_db(path=None):
    db_path = Path(path) if path else DB_PATH
    conn = sqlite3.connect(db_path)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS alerts (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               type TEXT, severity TEXT, title TEXT, detail TEXT,
               source TEXT, ip TEXT, user TEXT,
               first_seen TEXT, last_seen TEXT, count INTEGER,
               recommended_action TEXT, status TEXT DEFAULT 'open',
               created_at TEXT DEFAULT (datetime('now')))"""
    )
    conn.commit()
    return conn


def save_alerts(alerts, path=None):
    """Insert alerts, skipping exact duplicates (same type/ip/title/first_seen)."""
    conn = get_db(path)
    inserted = 0
    for a in alerts:
        cur = conn.execute(
            "SELECT id FROM alerts WHERE type=? AND title=? AND first_seen=?"
            " AND detail=?",
            (a["type"], a["title"], a["first_seen"], a["detail"]))
        if cur.fetchone():
            continue
        conn.execute(
            "INSERT INTO alerts (type, severity, title, detail, source, ip,"
            " user, first_seen, last_seen, count, recommended_action)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (a["type"], a["severity"], a["title"], a["detail"], a["source"],
             a.get("ip"), a.get("user"), a["first_seen"], a["last_seen"],
             a["count"], a["recommended_action"]))
        inserted += 1
    conn.commit()
    conn.close()
    return inserted


def list_alerts(severity=None, alert_type=None, status=None,
                limit=200, path=None):
    conn = get_db(path)
    query = ("SELECT id, type, severity, title, detail, source, ip, user,"
             " first_seen, last_seen, count, recommended_action, status"
             " FROM alerts WHERE 1=1")
    params = []
    if severity:
        query += " AND severity=?"
        params.append(severity)
    if alert_type:
        query += " AND type=?"
        params.append(alert_type)
    if status:
        query += " AND status=?"
        params.append(status)
    query += " ORDER BY first_seen DESC LIMIT ?"
    params.append(limit)
    rows = conn.execute(query, params).fetchall()
    conn.close()
    cols = ["id", "type", "severity", "title", "detail", "source", "ip",
            "user", "first_seen", "last_seen", "count",
            "recommended_action", "status"]
    return [dict(zip(cols, r)) for r in rows]


def get_alert(alert_id, path=None):
    conn = get_db(path)
    row = conn.execute(
        "SELECT id, type, severity, title, detail, source, ip, user,"
        " first_seen, last_seen, count, recommended_action, status"
        " FROM alerts WHERE id=?", (alert_id,)).fetchone()
    conn.close()
    if not row:
        return None
    cols = ["id", "type", "severity", "title", "detail", "source", "ip",
            "user", "first_seen", "last_seen", "count",
            "recommended_action", "status"]
    return dict(zip(cols, row))


def set_status(alert_id, status, path=None):
    if status not in ("open", "investigating", "resolved", "false_positive"):
        raise ValueError(f"Unknown status: {status}")
    conn = get_db(path)
    cur = conn.execute("UPDATE alerts SET status=? WHERE id=?",
                       (status, alert_id))
    conn.commit()
    conn.close()
    return cur.rowcount


def stats(path=None):
    conn = get_db(path)
    total = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    by_sev = dict(conn.execute(
        "SELECT severity, COUNT(*) FROM alerts GROUP BY severity").fetchall())
    by_type = dict(conn.execute(
        "SELECT type, COUNT(*) FROM alerts GROUP BY type").fetchall())
    open_count = conn.execute(
        "SELECT COUNT(*) FROM alerts WHERE status='open'").fetchone()[0]
    conn.close()
    return {"total": total, "open": open_count,
            "by_severity": by_sev, "by_type": by_type}


def clear_all(path=None):
    conn = get_db(path)
    conn.execute("DELETE FROM alerts")
    conn.commit()
    conn.close()

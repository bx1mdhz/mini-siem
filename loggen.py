#!/usr/bin/env python3
"""Demo log generator for Mini SIEM — creates realistic sample logs.

Everything here is fake demo data (fake IPs, fake users) so the tool can be
tested without any real system. Run it, then ingest the logs with siem_tool.py.
"""
import random
from datetime import datetime, timedelta
from pathlib import Path

FAKE_ATTACKER = "203.0.113.45"   # TEST-NET-3, reserved for documentation
FAKE_ATTACKER2 = "198.51.100.23"  # TEST-NET-2
OFFICE_IP = "192.168.1.10"
USERS = ["kadim", "admin", "root", "mohamed", "support", "guest"]
ATTACK_USERS = ["admin", "root", "test", "oracle", "postgres"]

AUTH_TEMPLATE = (
    "{ts} shop-server sshd[{pid}]: Failed password for {user} from {ip} "
    "port {port} ssh2"
)
AUTH_OK = "{ts} shop-server sshd[{pid}]: Accepted password for {user} from {ip} port {port} ssh2"
AUTH_INVALID = (
    "{ts} shop-server sshd[{pid}]: Failed password for invalid user {user} "
    "from {ip} port {port} ssh2"
)


def _fmt(dt):
    return dt.strftime("%b %e %H:%M:%S")


def generate_auth_log(seed=42, path=None):
    rng = random.Random(seed)
    base = datetime(2026, 12, 8, 8, 0, 0)
    lines = []

    # Normal office logins through the morning.
    for i in range(12):
        t = base + timedelta(minutes=rng.randint(0, 300))
        user = rng.choice(["kadim", "mohamed", "support"])
        lines.append(AUTH_OK.format(ts=_fmt(t), pid=rng.randint(1000, 9999),
                                    user=user, ip=OFFICE_IP,
                                    port=rng.randint(40000, 60000)))

    # Brute-force burst: 7 failed logins from one attacker IP in 6 minutes.
    burst_start = base + timedelta(hours=2, minutes=15)
    for i in range(7):
        t = burst_start + timedelta(seconds=i * 50 + rng.randint(0, 20))
        user = ATTACK_USERS[i % len(ATTACK_USERS)]
        tpl = AUTH_INVALID if i % 2 else AUTH_TEMPLATE
        lines.append(tpl.format(ts=_fmt(t), pid=rng.randint(1000, 9999),
                                user=user, ip=FAKE_ATTACKER,
                                port=rng.randint(40000, 60000)))

    # A smaller burst (3 fails) — below the brute-force threshold.
    small_start = base + timedelta(hours=3, minutes=40)
    for i in range(3):
        t = small_start + timedelta(seconds=i * 90)
        lines.append(AUTH_TEMPLATE.format(
            ts=_fmt(t), pid=rng.randint(1000, 9999), user="admin",
            ip=FAKE_ATTACKER2, port=rng.randint(40000, 60000)))

    # One-off failed login from the office (typo, not an attack).
    t = base + timedelta(hours=4, minutes=5)
    lines.append(AUTH_TEMPLATE.format(ts=_fmt(t), pid=4321, user="kadim",
                                      ip=OFFICE_IP, port=51234))

    # New admin user created + added to sudo.
    t = base + timedelta(hours=5, minutes=10)
    lines.append(f"{_fmt(t)} shop-server useradd[8812]: new user: "
                 f"name=backup_admin, UID=1001, GID=1001, home=/home/backup_admin, shell=/bin/bash")
    lines.append(f"{_fmt(t)} shop-server usermod[8819]: add 'backup_admin' to group 'sudo'")

    # USB device plugged in.
    t = base + timedelta(hours=5, minutes=32)
    lines.append(f"{_fmt(t)} shop-server kernel: usb 1-2: New USB device found, "
                 f"idVendor=0951, idProduct=1666, Product: DataTraveler 3.0")
    lines.append(f"{_fmt(t)} shop-server kernel: usb-storage 1-2:1.0: USB Mass Storage device detected")

    # Normal background noise.
    for i in range(6):
        t = base + timedelta(minutes=rng.randint(0, 400))
        lines.append(f"{_fmt(t)} shop-server CRON[2041]: (root) CMD (cd / && run-parts --report /etc/cron.hourly)")

    lines.sort(key=lambda line: line[:15])
    text = "\n".join(lines) + "\n"
    if path:
        Path(path).write_text(text, encoding="utf-8")
    return text


def generate_windows_log(seed=42, path=None):
    rng = random.Random(seed)
    base = datetime(2026, 12, 8, 9, 0, 0)
    lines = []

    def win(t, event, msg):
        return f"{t.strftime('%Y-%m-%d %H:%M:%S')} {event} {msg}"

    # Normal logon.
    lines.append(win(base, 4624,
                     "An account was successfully logged on. Account Name: kadim "
                     "Source Network Address: 192.168.1.20 Logon Type: 2"))
    # Failed logons from the attacker (5 in 8 minutes -> brute force).
    burst = base + timedelta(hours=1, minutes=30)
    for i in range(5):
        t = burst + timedelta(minutes=i * 2)
        lines.append(win(t, 4625,
                         "An account failed to log on. Account Name: Administrator "
                         f"Source Network Address: {FAKE_ATTACKER} Failure Reason: Unknown user name or bad password."))

    # New user created and added to Administrators.
    t = base + timedelta(hours=3)
    lines.append(win(t, 4720,
                     "A user account was created. Account Name: temp_admin "
                     "Account Domain: SHOP-PC"))
    lines.append(win(t + timedelta(minutes=2), 4732,
                   "A member was added to a security-enabled local group. "
                   "Group: Administrators Member: temp_admin"))

    # USB device.
    t = base + timedelta(hours=4, minutes=15)
    lines.append(win(t, 6416,
                     "A new external device was recognized. "
                     "Device: USB Mass Storage Device (Kingston DataTraveler)"))

    text = "\n".join(lines) + "\n"
    if path:
        Path(path).write_text(text, encoding="utf-8")
    return text


def main():
    import argparse
    parser = argparse.ArgumentParser(description="Generate demo logs for Mini SIEM.")
    parser.add_argument("--out", default="sample_logs",
                        help="Output folder (default: sample_logs)")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    auth = generate_auth_log(seed=args.seed, path=out / "auth.log")
    win = generate_windows_log(seed=args.seed, path=out / "windows_events.log")
    print(f"Wrote {out / 'auth.log'} ({auth.count(chr(10))} lines)")
    print(f"Wrote {out / 'windows_events.log'} ({win.count(chr(10))} lines)")


if __name__ == "__main__":
    main()

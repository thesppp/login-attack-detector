"""Tests on small hand-made log lines.

Run from the project folder:  python -m pytest -v
"""
from datetime import datetime

import pandas as pd

from src.parser import parse_line
from src.rules import detect_brute_force, run_all_rules


def log_line(time, message):
    """Build one OpenSSH log line, e.g. log_line("10:00:00", "Failed password ...")."""
    return f"Dec 10 {time} LabSZ sshd[1234]: {message}"


def events_from(lines):
    """Parse hand-made lines into the same table that parse_log builds from a file."""
    return pd.DataFrame([parse_line(line) for line in lines])


def test_parse_failed_password_line():
    line = log_line("08:15:02", "Failed password for admin from 5.6.7.8 port 22 ssh2")
    assert parse_line(line) == {
        "timestamp": datetime(2000, 12, 10, 8, 15, 2),
        "event": "failed_password",
        "username": "admin",
        "ip": "5.6.7.8",
    }


def test_parse_ignores_irrelevant_line():
    line = log_line("08:15:02", "pam_unix(sshd:auth): check pass; user unknown")
    assert parse_line(line) is None


def test_brute_force_triggers_at_threshold():
    # Boundary test: exactly 5 failures (= the threshold) must already be an alert.
    lines = [log_line(f"10:00:{s:02d}", "Failed password for root from 10.0.0.66 port 22 ssh2")
             for s in (0, 10, 20, 30, 40)]
    findings = detect_brute_force(events_from(lines), threshold=5, window_minutes=10)
    assert len(findings) == 1
    assert findings[0]["ip"] == "10.0.0.66"


def test_normal_user_does_not_trigger():
    lines = [
        log_line("09:00:00", "Failed password for alice from 192.168.1.20 port 22 ssh2"),
        log_line("09:00:20", "Failed password for alice from 192.168.1.20 port 22 ssh2"),
        log_line("09:00:40", "Accepted password for alice from 192.168.1.20 port 22 ssh2"),
    ]
    findings = run_all_rules(events_from(lines), threshold=5, window_minutes=10)
    assert findings.empty


def test_success_after_failures_is_high():
    lines = [log_line(f"10:00:0{s}", "Failed password for root from 10.0.0.66 port 22 ssh2")
             for s in range(5)]
    lines.append(log_line("10:00:09", "Accepted password for root from 10.0.0.66 port 22 ssh2"))
    findings = run_all_rules(events_from(lines))
    assert findings.iloc[0]["rule"] == "success_after_failures"
    assert findings.iloc[0]["severity"] == "high"

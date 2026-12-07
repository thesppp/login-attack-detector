"""Turn OpenSSH log lines into a table (pandas DataFrame).

Run from the project folder:  python -m src.parser
"""
import re
from datetime import datetime

import pandas as pd

# Syslog lines have no year (e.g. "Dec 10 06:55:46"). We add a fixed year so
# Python can build real timestamps. Only the order and gaps between events
# matter for detection, so the exact year does not change the results.
YEAR = 2000

# Every line: "<timestamp> <server> sshd[<pid>]: <message>"
LINE_RE = re.compile(
    r"^(?P<timestamp>\w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2}) \S+ sshd\[\d+\]: (?P<message>.*)$"
)

IP = r"(?P<ip>\d+\.\d+\.\d+\.\d+)"

# One pattern per event type we care about. All other lines are ignored.
EVENT_PATTERNS = {
    "failed_password": re.compile(rf"^Failed password for (?:invalid user )?(?P<user>\S+) from {IP}"),
    "invalid_user": re.compile(rf"^Invalid user (?P<user>\S+) from {IP}"),
    "accepted": re.compile(rf"^Accepted \S+ for (?P<user>\S+) from {IP}"),
    "disconnect": re.compile(rf"^(?:error: )?Received disconnect from {IP}"),
}


def parse_line(line):
    """Return a dict for one relevant log line, or None if we ignore the line."""
    line_match = LINE_RE.match(line)
    if not line_match:
        return None

    message = line_match.group("message")
    for event, pattern in EVENT_PATTERNS.items():
        m = pattern.match(message)
        if m:
            timestamp = datetime.strptime(
                f"{YEAR} {line_match.group('timestamp')}", "%Y %b %d %H:%M:%S"
            )
            return {
                "timestamp": timestamp,
                "event": event,
                "username": m.groupdict().get("user"),  # disconnect lines have no user
                "ip": m.group("ip"),
            }
    return None


def parse_log(path):
    """Read a log file and return a DataFrame with one row per relevant event."""
    rows = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            row = parse_line(line.rstrip("\n"))
            if row:
                rows.append(row)
    return pd.DataFrame(rows, columns=["timestamp", "event", "username", "ip"])


if __name__ == "__main__":
    df = parse_log("data/OpenSSH_2k.log")
    print(f"Parsed {len(df)} relevant events.\n")
    print("Events by type:")
    print(df["event"].value_counts().to_string())
    print("\nFirst 5 rows:")
    print(df.head().to_string())

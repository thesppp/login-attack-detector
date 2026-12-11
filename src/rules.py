"""Detection rules: turn the event table into security findings.

Run from the project folder:  python -m src.rules
"""
import pandas as pd

# ------------------- Detection settings (tune these) -------------------
BRUTE_FORCE_THRESHOLD = 5        # N failed passwords from one IP ...
BRUTE_FORCE_WINDOW_MINUTES = 10  # ... within M minutes = brute force
SPRAYING_MIN_USERNAMES = 5       # one IP trying this many different usernames
COMPROMISE_MIN_FAILURES = 5      # failures from an IP before it logs in successfully
# ------------------------------------------------------------------------

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


def max_failures_in_window(timestamps, window_minutes):
    """Return the highest number of failures inside any window of this length."""
    counts = pd.Series(1, index=timestamps.sort_values())
    return int(counts.rolling(f"{window_minutes}min").sum().max())


def detect_brute_force(df, threshold=BRUTE_FORCE_THRESHOLD,
                       window_minutes=BRUTE_FORCE_WINDOW_MINUTES):
    """Brute force (MITRE ATT&CK T1110): many failed passwords from one IP in a short time."""
    failed = df[df["event"] == "failed_password"]
    findings = []
    for ip, group in failed.groupby("ip"):
        peak = max_failures_in_window(group["timestamp"], window_minutes)
        if peak >= threshold:
            findings.append({
                "rule": "brute_force",
                "severity": "medium" if peak >= 2 * threshold else "low",
                "ip": ip,
                "details": f"{peak} failed passwords within {window_minutes} min "
                           f"({len(group)} in total)",
            })
    return findings


def detect_username_spraying(df, min_usernames=SPRAYING_MIN_USERNAMES):
    """One IP trying many different usernames (a list of common names)."""
    attempts = df[df["event"].isin(["failed_password", "invalid_user"])]
    findings = []
    for ip, group in attempts.groupby("ip"):
        usernames = group["username"].nunique()
        if usernames >= min_usernames:
            examples = ", ".join(group["username"].value_counts().index[:5])
            findings.append({
                "rule": "username_spraying",
                "severity": "medium",
                "ip": ip,
                "details": f"{usernames} different usernames tried (most tried: {examples})",
            })
    return findings


def detect_success_after_failures(df, min_failures=COMPROMISE_MIN_FAILURES):
    """A successful login from an IP that failed many times before: possible compromise."""
    failed = df[df["event"] == "failed_password"]
    findings = []
    for _, login in df[df["event"] == "accepted"].iterrows():
        earlier = failed[(failed["ip"] == login["ip"]) &
                         (failed["timestamp"] <= login["timestamp"])]
        if len(earlier) >= min_failures:
            findings.append({
                "rule": "success_after_failures",
                "severity": "high",
                "ip": login["ip"],
                "details": f"logged in as '{login['username']}' at "
                           f"{login['timestamp']:%b %d %H:%M:%S} after {len(earlier)} failed passwords",
            })
    return findings


def run_all_rules(df, threshold=BRUTE_FORCE_THRESHOLD,
                  window_minutes=BRUTE_FORCE_WINDOW_MINUTES):
    """Run every rule and return one table of findings, most severe first."""
    findings = (detect_success_after_failures(df)
                + detect_brute_force(df, threshold, window_minutes)
                + detect_username_spraying(df))
    table = pd.DataFrame(findings, columns=["rule", "severity", "ip", "details"])
    return table.sort_values(by="severity", key=lambda s: s.map(SEVERITY_ORDER),
                             kind="stable").reset_index(drop=True)


if __name__ == "__main__":
    from src.parser import parse_log

    events = parse_log("data/OpenSSH_2k.log")
    findings = run_all_rules(events)
    print(f"Findings: {len(findings)}")
    print(findings["severity"].value_counts().to_string(), "\n")
    print(findings.to_string(index=False))

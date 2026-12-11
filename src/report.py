"""Build a Markdown report and a chart from the events and findings.

Run from the project folder:  python -m src.report
"""
from pathlib import Path

import matplotlib
matplotlib.use("Agg")  # draw charts into files; no window needed
import matplotlib.dates as mdates
import matplotlib.pyplot as plt
import pandas as pd

from src import rules

TOP_IPS = 10            # rows in the "top attacking IPs" table
CHART_BIN_MINUTES = 10  # each bar in the chart covers this many minutes
BAR_COLOR = "#257de0"
TIME_FMT = "%b %d %H:%M:%S"


def markdown_table(df):
    """Turn a DataFrame into a Markdown table (header row, separator, data rows)."""
    lines = ["| " + " | ".join(df.columns) + " |",
             "|" + "---|" * len(df.columns)]
    for row in df.itertuples(index=False):
        lines.append("| " + " | ".join(str(value) for value in row) + " |")
    return "\n".join(lines)


def make_chart(events, path):
    """Bar chart: number of failed passwords in each time bin."""
    failed = events[events["event"] == "failed_password"]
    counts = failed.set_index("timestamp").resample(f"{CHART_BIN_MINUTES}min").size()
    bin_width = pd.Timedelta(minutes=CHART_BIN_MINUTES)

    fig, ax = plt.subplots(figsize=(10, 4))
    ax.bar(counts.index, counts.values, width=bin_width * 0.85, align="edge", color=BAR_COLOR)

    # Label only the highest bar, so the peak is easy to read.
    peak_time = counts.idxmax()
    ax.annotate(str(counts.max()), (peak_time + bin_width / 2, counts.max()),
                xytext=(0, 3), textcoords="offset points", ha="center", color="#191919")

    ax.set_title(f"Failed SSH passwords per {CHART_BIN_MINUTES} minutes",
                 loc="left", color="#191919")
    ax.set_xlabel(f"Time ({counts.index[0]:%b %d})", color="#666666")
    ax.set_ylabel("Failed passwords", color="#666666")
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M"))
    ax.tick_params(colors="#666666")
    ax.grid(axis="y", color="#e7e7e7")
    ax.set_axisbelow(True)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color("#c2c2c2")

    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def top_attackers(events, findings, n=TOP_IPS):
    """The IPs with the most failed passwords, plus which rules they triggered."""
    failed = events[events["event"] == "failed_password"]
    table = failed.groupby("ip").agg(
        failed_passwords=("event", "size"),
        usernames=("username", "nunique"),
        first_seen=("timestamp", "min"),
        last_seen=("timestamp", "max"),
    ).sort_values("failed_passwords", ascending=False).head(n)

    rules_per_ip = findings.groupby("ip")["rule"].apply(lambda r: ", ".join(sorted(r)))
    table["findings"] = table.index.map(rules_per_ip).fillna("none")
    table["first_seen"] = table["first_seen"].dt.strftime(TIME_FMT)
    table["last_seen"] = table["last_seen"].dt.strftime(TIME_FMT)
    return table.reset_index()


def key_points(events, findings):
    """A few plain-English sentences that summarise the incident."""
    failed = events[events["event"] == "failed_password"]
    per_ip = failed["ip"].value_counts()
    top_user = failed["username"].value_counts()
    points = [
        f"{per_ip.size} IPs made {len(failed)} failed password attempts.",
        f"The most active IP, {per_ip.index[0]}, made {per_ip.iloc[0]} of them "
        f"({per_ip.iloc[0] / len(failed):.0%}).",
        f"The most targeted username was `{top_user.index[0]}` ({top_user.iloc[0]} failed attempts).",
    ]
    high = findings[findings["severity"] == "high"]
    if high.empty:
        points.append("No successful login came from an IP with many failed attempts "
                      "(no sign of a compromised account from these rules).")
    else:
        points.append(f"**{len(high)} possible compromise(s)**: a successful login after many "
                      "failed attempts. Investigate these first.")
    return points


def build_report(events, findings, log_path, threshold, window_minutes, out_dir="reports"):
    """Write reports/report.md and reports/failed_attempts.png. Return the report path."""
    out_dir = Path(out_dir)
    out_dir.mkdir(exist_ok=True)
    chart_name = "failed_attempts.png"
    make_chart(events, out_dir / chart_name)

    start, end = events["timestamp"].min(), events["timestamp"].max()
    hours = (end - start).total_seconds() / 3600
    event_counts = events["event"].value_counts().rename_axis("event").reset_index(name="count")
    severity_counts = findings["severity"].value_counts()

    parts = [
        "# SSH login attack report",
        "",
        "## Summary",
        "",
        f"- **Log file:** `{log_path}`",
        f"- **Time range:** {start:{TIME_FMT}} to {end:{TIME_FMT}} ({hours:.1f} hours)",
        f"- **Source IPs seen:** {events['ip'].nunique()}",
        f"- **Findings:** {severity_counts.get('high', 0)} high, "
        f"{severity_counts.get('medium', 0)} medium, {severity_counts.get('low', 0)} low",
        "",
        "**Key points**",
        "",
        *[f"- {point}" for point in key_points(events, findings)],
        "",
        "**Events by type**",
        "",
        markdown_table(event_counts),
        "",
        f"![Failed SSH passwords per {CHART_BIN_MINUTES} minutes]({chart_name})",
        "",
        f"## Top {TOP_IPS} attacking IPs",
        "",
        markdown_table(top_attackers(events, findings)),
        "",
        "## Findings by severity",
    ]
    for severity in ("high", "medium", "low"):
        section = findings[findings["severity"] == severity]
        parts += ["", f"### {severity.capitalize()} ({len(section)})", ""]
        parts.append(markdown_table(section[["rule", "ip", "details"]]) if len(section) else "None.")

    parts += [
        "",
        "## Detection settings",
        "",
        f"- Brute force: at least {threshold} failed passwords from one IP within {window_minutes} minutes "
        f"(low if under {2 * threshold}, medium if {2 * threshold} or more)",
        f"- Username spraying: one IP trying at least {rules.SPRAYING_MIN_USERNAMES} different usernames (medium)",
        f"- Success after failures: a successful login after at least {rules.COMPROMISE_MIN_FAILURES} "
        "failed passwords from the same IP (high)",
        "",
    ]

    report_path = out_dir / "report.md"
    report_path.write_text("\n".join(parts), encoding="utf-8")
    return report_path


def print_summary(events, findings, report_path):
    """Short summary for the terminal."""
    failed = events[events["event"] == "failed_password"]
    severity_counts = findings["severity"].value_counts()
    top_ip = failed["ip"].value_counts()
    print(f"Events parsed:     {len(events)} "
          f"({events['timestamp'].min():{TIME_FMT}} to {events['timestamp'].max():{TIME_FMT}})")
    print(f"Failed passwords:  {len(failed)} from {top_ip.size} IPs")
    print(f"Top attacker:      {top_ip.index[0]} ({top_ip.iloc[0]} failed passwords)")
    print(f"Findings:          {severity_counts.get('high', 0)} high, "
          f"{severity_counts.get('medium', 0)} medium, {severity_counts.get('low', 0)} low")
    print(f"Report saved to:   {report_path}")


if __name__ == "__main__":
    from src.parser import parse_log

    log_path = "data/OpenSSH_2k.log"
    events = parse_log(log_path)
    findings = rules.run_all_rules(events)
    report_path = build_report(events, findings, log_path,
                               rules.BRUTE_FORCE_THRESHOLD, rules.BRUTE_FORCE_WINDOW_MINUTES)
    print_summary(events, findings, report_path)

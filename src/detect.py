"""Command-line entry point: parse an SSH log, run the detection rules, write the report.

Example:
    python -m src.detect --log data/OpenSSH_2k.log --threshold 5 --window 10
"""
import argparse
import sys
from pathlib import Path

from src import rules
from src.parser import parse_log
from src.report import build_report, print_summary


def get_args():
    parser = argparse.ArgumentParser(
        description="Detect SSH brute-force attacks in a log file and write a Markdown report.")
    parser.add_argument("--log", default="data/OpenSSH_2k.log",
                        help="path to the SSH log file (default: %(default)s)")
    parser.add_argument("--threshold", type=int, default=rules.BRUTE_FORCE_THRESHOLD,
                        help="failed passwords from one IP that count as brute force (default: %(default)s)")
    parser.add_argument("--window", type=int, default=rules.BRUTE_FORCE_WINDOW_MINUTES,
                        help="time window in minutes for the brute-force rule (default: %(default)s)")
    return parser.parse_args()


def main():
    args = get_args()

    if not Path(args.log).exists():
        sys.exit(f"Log file not found: {args.log}\n"
                 "To get the sample log, run: python -m src.download_data")

    events = parse_log(args.log)
    if events.empty:
        sys.exit(f"No SSH login events found in {args.log}. Is it an OpenSSH log?")

    findings = rules.run_all_rules(events, args.threshold, args.window)
    report_path = build_report(events, findings, args.log, args.threshold, args.window)
    print_summary(events, findings, report_path)


if __name__ == "__main__":
    main()

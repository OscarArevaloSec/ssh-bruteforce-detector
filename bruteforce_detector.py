#!/usr/bin/env python3
"""SSH brute-force detector CLI.

Examples:
    python bruteforce_detector.py samples/auth.log
    python bruteforce_detector.py samples/auth.log --report out.md --threshold 5
"""
from __future__ import annotations

import argparse
import sys

from detector.parser import parse_file
from detector.detect import analyze
from detector.report import build_report


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Detect SSH brute-force attacks in an auth.log.")
    p.add_argument("logfile", help="Path to the auth.log file to analyze.")
    p.add_argument("-t", "--threshold", type=int, default=5,
                   help="Failed attempts within the window to flag brute-force (default: 5).")
    p.add_argument("-w", "--window", type=int, default=60,
                   help="Sliding window in seconds for the rate check (default: 60).")
    p.add_argument("-r", "--report", metavar="FILE",
                   help="Write a full markdown incident report to FILE.")
    p.add_argument("--year", type=int, default=None,
                   help="Year for the log's timestamps (default: current year).")
    args = p.parse_args(argv)

    try:
        events = parse_file(args.logfile, year=args.year)
    except FileNotFoundError:
        print(f"error: file not found: {args.logfile}", file=sys.stderr)
        return 2

    findings = analyze(events, threshold=args.threshold, window_seconds=args.window)

    # Console summary.
    print(f"Parsed {len(events)} SSH login events from {len(findings)} source IP(s).\n")
    flagged = [f for f in findings if f.is_bruteforce]
    if not flagged:
        print("No brute-force activity detected.")
    for f in flagged:
        tag = "  <-- SUCCESSFUL LOGIN (compromise)" if f.is_compromise else ""
        print(f"[{f.severity}] {f.ip}: {f.failed} failed "
              f"(peak {f.max_in_window}/{args.window}s), "
              f"{f.accepted} accepted{tag}")

    if args.report:
        md = build_report(findings, args.threshold, args.window, args.logfile)
        with open(args.report, "w", encoding="utf-8") as fh:
            fh.write(md)
        print(f"\nReport written to {args.report}")

    # Exit code 1 signals a detection (handy for SIEM/cron pipelines).
    return 1 if flagged else 0


if __name__ == "__main__":
    raise SystemExit(main())

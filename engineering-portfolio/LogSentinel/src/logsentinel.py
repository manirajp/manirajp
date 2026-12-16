#!/usr/bin/env python3
"""LogSentinel: defensive SSH authentication-log triage."""

import argparse
import collections
import json
import re
import sys
from pathlib import Path

IPV4 = r"(?:\d{1,3}\.){3}\d{1,3}"
PATTERNS = (
    re.compile(rf"Failed password for (?:invalid user )?.*? from (?P<ip>{IPV4}) port \d+"),
    re.compile(rf"Invalid user .*? from (?P<ip>{IPV4}) port \d+"),
)

def extract_source_ip(line: str):
    for pattern in PATTERNS:
        match = pattern.search(line)
        if match:
            candidate = match.group("ip")
            octets = candidate.split(".")
            if all(0 <= int(part) <= 255 for part in octets):
                return candidate
    return None

def analyze(path: Path, threshold: int):
    counts = collections.Counter()
    parsed = 0
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            ip = extract_source_ip(line)
            if ip:
                parsed += 1
                counts[ip] += 1
    flagged = {ip: count for ip, count in counts.items() if count >= threshold}
    return {
        "file": path.name,
        "events_parsed": parsed,
        "unique_source_ips": len(counts),
        "threshold": threshold,
        "failures_by_source": dict(sorted(counts.items(), key=lambda item: (-item[1], item[0]))),
        "sources_at_or_above_threshold": dict(sorted(flagged.items(), key=lambda item: (-item[1], item[0]))),
        "disclaimer": "Triage indicators only; repeated failures do not establish malicious attribution."
    }

def main():
    parser = argparse.ArgumentParser(description="Analyze SSH authentication failures in a log file.")
    sub = parser.add_subparsers(dest="command", required=True)
    cmd = sub.add_parser("analyze", help="Analyze a sanitized authentication log")
    cmd.add_argument("logfile", type=Path)
    cmd.add_argument("--threshold", type=int, default=5, help="Flag sources with at least N failures (default: 5)")
    cmd.add_argument("--json", type=Path, dest="json_path", help="Write machine-readable JSON report")
    args = parser.parse_args()

    if args.threshold < 1:
        parser.error("--threshold must be at least 1")
    if not args.logfile.is_file():
        print(f"Error: file not found: {args.logfile}", file=sys.stderr)
        return 2

    try:
        report = analyze(args.logfile, args.threshold)
    except OSError as exc:
        print(f"Error reading log: {exc}", file=sys.stderr)
        return 2

    print("LogSentinel - authentication log review")
    print(f"Events parsed: {report['events_parsed']}")
    print(f"Unique source IPs: {report['unique_source_ips']}")
    print(f"Sources over threshold ({args.threshold}):")
    flagged = report["sources_at_or_above_threshold"]
    if flagged:
        for ip, count in flagged.items():
            print(f"  {ip}: {count} failures")
    else:
        print("  None")
    if args.json_path:
        try:
            args.json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            print(f"JSON report written to: {args.json_path}")
        except OSError as exc:
            print(f"Error writing JSON report: {exc}", file=sys.stderr)
            return 2
    print(report["disclaimer"])
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

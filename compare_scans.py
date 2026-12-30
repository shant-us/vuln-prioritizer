#!/usr/bin/env python3
"""Compare two scanner exports and show new, fixed and still-open findings."""
import argparse
import sys

from prioritize import read_findings


def index(findings):
    return {(f["host"], f["title"], tuple(f["cves"])): f for f in findings}


def compare(previous, current):
    old, new = index(previous), index(current)
    return {
        "New": [new[k] for k in new if k not in old],
        "Fixed": [old[k] for k in old if k not in new],
        "Still open": [new[k] for k in new if k in old],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("previous", help="older scan CSV")
    parser.add_argument("current", help="newer scan CSV")
    args = parser.parse_args()
    try:
        previous, current = read_findings(args.previous), read_findings(args.current)
    except (OSError, ValueError) as error:
        sys.exit(f"Error: {error}")

    groups = compare(previous, current)
    for label, findings in groups.items():
        print(f"{label}: {len(findings)}")
        for f in sorted(findings, key=lambda f: -(f["cvss"] or 0)):
            cvss = "n/a" if f["cvss"] is None else f["cvss"]
            print(f"  {f['host']:<16} CVSS {cvss:<5} {f['title']}")
    total = len(groups["Fixed"]) + len(groups["Still open"])
    if total:
        print(f"\nFixed since previous scan: {len(groups['Fixed']) / total:.0%}")


if __name__ == "__main__":
    main()

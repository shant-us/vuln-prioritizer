#!/usr/bin/env python3
"""Rank vulnerability scanner findings by real-world risk.

Combines CVSS (severity), EPSS (likelihood of exploitation), CISA KEV
(known exploitation) and asset criticality into a P1-P4 priority.
"""
import argparse
import csv
import json
import re
import sys
import urllib.parse
import urllib.request
from datetime import date, timedelta

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
EPSS_BATCH = 100
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

# Remediation target in days for each priority.
SLA_DAYS = {"P1": 7, "P2": 14, "P3": 30, "P4": 90}

# Accepted column names, best first. Add your own export's headers here.
COLUMNS = {
    "host": ["host", "ip", "ip address", "asset", "dns"],
    "title": ["title", "name", "plugin name", "vulnerability"],
    "cve": ["cve", "cve id", "cves"],
    "cvss": ["cvss", "cvss v3.0 base score", "cvss3.1 base", "cvss3 base",
             "cvss v2.0 base score", "cvss base"],
}
OUTPUT_FIELDS = ["priority", "due_date", "host", "criticality", "title", "cves",
                 "cvss", "epss", "kev", "reason"]


def fetch_json(url):
    request = urllib.request.Request(url, headers={"User-Agent": "vuln-prioritizer"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def fetch_kev():
    return {v["cveID"].upper() for v in fetch_json(KEV_URL)["vulnerabilities"]}


def fetch_epss(cves):
    scores, cves = {}, sorted(cves)
    for start in range(0, len(cves), EPSS_BATCH):
        batch = ",".join(cves[start:start + EPSS_BATCH])
        query = urllib.parse.urlencode({"cve": batch, "limit": EPSS_BATCH})
        for row in fetch_json(f"{EPSS_URL}?{query}")["data"]:
            scores[row["cve"].upper()] = float(row["epss"])
    return scores


def pick(row, field):
    """Return the first non-empty value among a field's accepted columns."""
    for name in COLUMNS[field]:
        if row.get(name):
            return row[name]
    return ""


def parse_cvss(text):
    """Read the leading number, so '9.8 (AV:N/...)' also works. None if absent."""
    match = re.match(r"\s*(\d+(?:\.\d+)?)", text)
    return float(match.group(1)) if match else None


def read_findings(path):
    with open(path, newline="", encoding="utf-8-sig") as handle:
        rows = [[cell.strip() for cell in row] for row in csv.reader(handle)]
    # Some exports put report details above the header, so search for it.
    for index, row in enumerate(rows):
        header = [cell.lower() for cell in row]
        if any(c in header for c in COLUMNS["host"]) and any(c in header for c in COLUMNS["cve"]):
            break
    else:
        raise ValueError(f"{path}: no header row with a host column and a CVE column")

    findings = []
    for values in rows[index + 1:]:
        row = dict(zip(header, values))
        host = pick(row, "host")
        if not host:
            continue
        findings.append({
            "host": host,
            "title": pick(row, "title"),
            "cves": sorted({c.upper() for c in CVE_RE.findall(pick(row, "cve"))}),
            "cvss": parse_cvss(pick(row, "cvss")),
        })
    return findings


def read_assets(path):
    with open(path, newline="", encoding="utf-8-sig") as handle:
        return {r["host"].strip(): r["criticality"].strip().lower() for r in csv.DictReader(handle)}


def assign_priority(cvss, epss, kev, criticality):
    """Return (priority, reason). See the README for the rules."""
    cvss, epss = cvss or 0, epss or 0
    if kev:
        return "P1", "Known exploited (CISA KEV)"
    if epss >= 0.5 and cvss >= 7:
        return "P1", "Exploitation likely and high severity"
    if cvss >= 9:
        priority, reason = "P2", "Critical severity"
    elif epss >= 0.1:
        priority, reason = "P2", "Elevated exploitation likelihood"
    elif cvss >= 7:
        priority, reason = "P3", "High severity"
    else:
        return "P4", "Lower severity and likelihood"
    if criticality == "high":
        raised = {"P2": "P1", "P3": "P2"}[priority]
        return raised, f"{reason}; raised for critical asset"
    return priority, reason


def prioritize(findings, epss_scores, kev_cves, assets, today):
    results = []
    for finding in findings:
        known = [epss_scores[c] for c in finding["cves"] if c in epss_scores]
        epss = max(known) if known else None
        kev = any(c in kev_cves for c in finding["cves"])
        criticality = assets.get(finding["host"], "medium")
        priority, reason = assign_priority(finding["cvss"], epss, kev, criticality)
        if finding["cvss"] is None:
            reason += "; no CVSS score, review manually"
        results.append({
            **finding, "epss": epss, "kev": kev, "criticality": criticality,
            "priority": priority, "reason": reason,
            "due_date": (today + timedelta(days=SLA_DAYS[priority])).isoformat(),
        })
    results.sort(key=lambda r: (r["priority"], not r["kev"], -(r["epss"] or 0), -(r["cvss"] or 0)))
    return results


def write_csv(path, results):
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=OUTPUT_FIELDS)
        writer.writeheader()
        for result in results:
            writer.writerow({**result, "cves": " ".join(result["cves"]),
                             "kev": "yes" if result["kev"] else "no"})


def print_summary(results, top):
    counts = {p: sum(r["priority"] == p for r in results) for p in SLA_DAYS}
    print(f"{len(results)} findings: " + ", ".join(f"{p}={n}" for p, n in counts.items()))
    print(f"\n{'PRI':<4} {'HOST':<16} {'CVSS':<5} {'EPSS':<6} {'KEV':<4} TITLE")
    for r in results[:top]:
        cvss = "n/a" if r["cvss"] is None else r["cvss"]
        epss = "n/a" if r["epss"] is None else f"{r['epss']:.3f}"
        print(f"{r['priority']:<4} {r['host']:<16} {cvss:<5} {epss:<6} "
              f"{'yes' if r['kev'] else 'no':<4} {r['title']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scan", help="scanner findings CSV")
    parser.add_argument("--assets", help="CSV with host and criticality (high, medium, low)")
    parser.add_argument("--output", default="prioritized.csv", help="output CSV path")
    parser.add_argument("--top", type=int, default=10, help="findings to print")
    args = parser.parse_args()
    try:
        findings = read_findings(args.scan)
        assets = read_assets(args.assets) if args.assets else {}
        cves = {c for f in findings for c in f["cves"]}
        # Stop on lookup failure: missing KEV data would understate risk.
        results = prioritize(findings, fetch_epss(cves), fetch_kev(), assets, date.today())
        write_csv(args.output, results)
    except (OSError, ValueError, KeyError) as error:
        sys.exit(f"Error: {error!r}")
    print_summary(results, args.top)
    print(f"\nFull results: {args.output}")


if __name__ == "__main__":
    main()

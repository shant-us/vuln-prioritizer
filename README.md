# vuln-prioritizer

Ranks vulnerability scanner findings by real-world risk, not CVSS alone.

It combines four signals:

- **CVSS:** how severe the vulnerability is
- **[EPSS](https://www.first.org/epss/):** how likely it is to be exploited in the next 30 days
- **[CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog):** whether it is already known to be exploited
- **Asset criticality:** how important the affected host is to the business

## Usage

Needs Python 3.9 or later and internet access. There is nothing to install.

```bash
python3 prioritize.py sample_data/scan.csv --assets sample_data/assets.csv
```

This prints a summary and writes every finding, with its reason and due date, to `prioritized.csv`. The sample data is fictional.

### Compare two scans

```bash
python3 compare_scans.py sample_data/previous_scan.csv sample_data/scan.csv
```

This lists new, fixed and still-open findings for monthly trend reports. "Fixed" means the finding is missing from the newer scan, so compare scans with the same scope and check that every host was reached.

## Priority rules

The first matching rule applies.

| Priority | Rule | Default target |
| --- | --- | --- |
| P1 | In CISA KEV, or EPSS ≥ 0.5 with CVSS ≥ 7 | 7 days |
| P2 | CVSS ≥ 9, or EPSS ≥ 0.1 | 14 days |
| P3 | CVSS ≥ 7 | 30 days |
| P4 | Everything else | 90 days |

P2 and P3 findings move up one level on assets marked `high`. The thresholds and targets are starting points: adjust them to your organisation's policy.

## Input

- **Scan CSV:** needs a host column and a CVE column. Common header names are recognised, and rows above the header are skipped. If your export uses other names, add them to `COLUMNS` in `prioritize.py`.
- **Assets CSV (optional):** `host,criticality` with `high`, `medium` or `low`. Unlisted hosts count as `medium`.

## Limitations

- Findings without a CVE, such as misconfigurations, are ranked on CVSS alone.
- Findings without a CVSS score are flagged for manual review.
- CVE IDs are sent to the FIRST EPSS API. Host names and IPs are not.

If you see `CERTIFICATE_VERIFY_FAILED` on macOS, run the `Install Certificates.command` that comes with Python.

## Tests

```bash
python3 -m unittest discover tests
```

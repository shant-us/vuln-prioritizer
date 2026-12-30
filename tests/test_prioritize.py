import os
import sys
import tempfile
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import prioritize as p


class PriorityRules(unittest.TestCase):
    def check(self, expected, cvss, epss, kev=False, criticality="medium"):
        self.assertEqual(p.assign_priority(cvss, epss, kev, criticality)[0], expected)

    def test_rules(self):
        self.check("P1", 5.0, 0.01, kev=True)
        self.check("P1", 7.0, 0.5)
        self.check("P2", 9.8, 0.01)
        self.check("P2", 5.0, 0.1)
        self.check("P3", 7.5, 0.01)
        self.check("P4", 5.0, 0.01)
        self.check("P4", None, None)

    def test_critical_asset_raises_priority(self):
        self.check("P1", 9.8, 0.01, criticality="high")
        self.check("P2", 7.5, 0.01, criticality="high")
        self.check("P4", 5.0, 0.01, criticality="high")


class Parsing(unittest.TestCase):
    def read(self, text):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "scan.csv")
            with open(path, "w") as handle:
                handle.write(text)
            return p.read_findings(path)

    def test_header_below_report_details_and_multiple_cves(self):
        rows = self.read('Report,Example\n\nIP,Title,CVE ID,CVSS3.1 Base\n'
                         '192.0.2.1,Test,"CVE-2024-0002, cve-2024-0001",9.8 (AV:N)\n')
        self.assertEqual(rows, [{"host": "192.0.2.1", "title": "Test", "cvss": 9.8,
                                 "cves": ["CVE-2024-0001", "CVE-2024-0002"]}])

    def test_missing_header_is_an_error(self):
        with self.assertRaises(ValueError):
            self.read("a,b\n1,2\n")


class Results(unittest.TestCase):
    def test_uses_highest_epss_and_sets_due_date(self):
        finding = {"host": "h", "title": "t", "cves": ["A", "B"], "cvss": 8.0}
        result = p.prioritize([finding], {"A": 0.1, "B": 0.9}, set(), {}, date(2026, 1, 1))[0]
        self.assertEqual((result["epss"], result["priority"], result["due_date"]),
                         (0.9, "P1", "2026-01-08"))

    def test_missing_cvss_is_flagged(self):
        finding = {"host": "h", "title": "t", "cves": [], "cvss": None}
        result = p.prioritize([finding], {}, set(), {}, date(2026, 1, 1))[0]
        self.assertIn("review manually", result["reason"])


if __name__ == "__main__":
    unittest.main()

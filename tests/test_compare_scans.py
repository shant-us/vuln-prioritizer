import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from compare_scans import compare


class Compare(unittest.TestCase):
    def test_groups(self):
        a, b, c = ({"host": h, "title": "t", "cves": [], "cvss": 5.0} for h in "abc")
        self.assertEqual(compare([a, b], [b, c]), {"New": [c], "Fixed": [a], "Still open": [b]})


if __name__ == "__main__":
    unittest.main()

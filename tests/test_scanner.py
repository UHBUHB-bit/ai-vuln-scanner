"""Simple tests for the v1 scanner (stdlib unittest only)."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ai_vuln_scanner.scanner import scan_file, scan_path

ROOT = Path(__file__).resolve().parents[1]


class TestScanner(unittest.TestCase):
    def test_vulnerable_example_flags_all_three_types(self):
        _, findings = scan_file(ROOT / "examples" / "vulnerable_example.py")
        types = {f.vuln_type for f in findings}
        self.assertIn("SQL Injection", types)
        self.assertIn("Cross-Site Scripting (XSS)", types)
        self.assertIn("Command Injection", types)
        self.assertGreaterEqual(len(findings), 3)

    def test_clean_example_has_no_findings(self):
        _, findings = scan_file(ROOT / "examples" / "clean_example.py")
        self.assertEqual(findings, [])

    def test_scan_directory(self):
        results = scan_path(ROOT / "examples")
        total = sum(len(f) for _, f in results)
        self.assertGreaterEqual(total, 3)


if __name__ == "__main__":
    unittest.main()

"""Tests for the v2 scanner (stdlib unittest only)."""

import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ai_vuln_scanner.llm import LocalTriage, NullTriage, OpenAITriage
from ai_vuln_scanner.scanner import scan_file, scan_path, scan_source

ROOT = Path(__file__).resolve().parents[1]


class TestScanner(unittest.TestCase):
    def test_vulnerable_example_flags_all_seven_types(self):
        _, findings = scan_file(ROOT / "examples" / "vulnerable_example.py")
        types = {f.vuln_type for f in findings}
        self.assertIn("SQL Injection", types)
        self.assertIn("Cross-Site Scripting (XSS)", types)
        self.assertIn("Command Injection", types)
        self.assertIn("Path Traversal", types)
        self.assertIn("Server-Side Request Forgery (SSRF)", types)
        self.assertIn("Hardcoded Secret", types)
        self.assertIn("Insecure Deserialization", types)
        # v1 had 4; v2 adds 2x Path Traversal, 1x SSRF, 1x Secret, 2x Deser.
        self.assertEqual(len(findings), 10)

    def test_clean_example_has_no_findings(self):
        _, findings = scan_file(ROOT / "examples" / "clean_example.py")
        self.assertEqual(findings, [])

    def test_scan_directory(self):
        results = scan_path(ROOT / "examples")
        total = sum(len(f) for _, f in results)
        self.assertEqual(total, 10)

    def test_new_rules_individually(self):
        cases = {
            "Path Traversal": "import os\ndef f(p):\n    return open(p).read()\n",
            "Server-Side Request Forgery (SSRF)": "import requests\ndef f(u):\n    return requests.get(u).text\n",
            "Hardcoded Secret": 'API_KEY = "sk-live-1234567890abcdef"\n',
            "Insecure Deserialization": "import pickle\ndef f(d):\n    return pickle.loads(d)\n",
        }
        for vuln_type, src in cases.items():
            with self.subTest(vuln_type=vuln_type):
                findings = scan_source(src, triage=NullTriage())
                self.assertIn(vuln_type, {f.vuln_type for f in findings})

    def test_hardcoded_secret_ignores_placeholders_and_env(self):
        src = (
            'API_KEY = "xxx"\n'
            'PASSWORD = "TODO-change-me"\n'
            'TOKEN = os.environ.get("TOKEN")\n'
            'SECRET = "short"\n'
        )
        self.assertEqual(scan_source(src, triage=NullTriage()), [])

    def test_yaml_safe_load_is_not_flagged(self):
        src = "import yaml\ndef f(d):\n    return yaml.safe_load(d)\n"
        self.assertEqual(scan_source(src, triage=NullTriage()), [])


class TestTriage(unittest.TestCase):
    GUARDED_PATH = (
        "import os\n"
        "def read_file(filename):\n"
        '    if ".." in filename:\n'
        '        raise ValueError("bad")\n'
        "    with open(filename) as f:\n"
        "        return f.read()\n"
    )
    CONSTANT_HOST_SSRF = (
        "import requests\n"
        "def fetch(user_id):\n"
        '    return requests.get(f"https://api.example.com/{user_id}").text\n'
    )

    def test_null_triage_keeps_guarded_path(self):
        findings = scan_source(self.GUARDED_PATH, triage=NullTriage())
        self.assertEqual([f.vuln_type for f in findings], ["Path Traversal"])

    def test_local_triage_drops_guarded_path(self):
        findings = scan_source(self.GUARDED_PATH, triage=LocalTriage())
        self.assertEqual(findings, [])

    def test_local_triage_downgrades_constant_host_ssrf(self):
        findings = scan_source(self.CONSTANT_HOST_SSRF, triage=LocalTriage())
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "Medium")
        self.assertIn("downgraded", findings[0].triage_note)

    def test_default_triage_is_local(self):
        # Default scan_source() drops the guarded case, like LocalTriage.
        self.assertEqual(scan_source(self.GUARDED_PATH), [])

    def test_openai_triage_without_key_falls_back(self):
        env = {k: v for k, v in os.environ.items()
               if k not in {"AI_VULN_SCANNER_LLM_API_KEY", "OPENAI_API_KEY"}}
        with mock.patch.dict(os.environ, env, clear=True):
            triage = OpenAITriage()
            self.assertIsNone(triage.api_key)
            findings = scan_source(self.GUARDED_PATH, triage=triage)
            # Local triage inside OpenAITriage still drops the guarded case.
            self.assertEqual(findings, [])
            kept = scan_source(
                "import requests\ndef f(u):\n    return requests.get(u).text\n",
                triage=triage,
            )
            self.assertEqual(len(kept), 1)
            self.assertEqual(kept[0].vuln_type, "Server-Side Request Forgery (SSRF)")

    def test_finding_to_dict_includes_triage_note_when_set(self):
        findings = scan_source(self.CONSTANT_HOST_SSRF, triage=LocalTriage())
        d = findings[0].to_dict()
        self.assertIn("triage_note", d)
        self.assertNotIn("triage_note", scan_source(
            "import requests\ndef f(u):\n    return requests.get(u).text\n",
            triage=NullTriage(),
        )[0].to_dict())


if __name__ == "__main__":
    unittest.main()

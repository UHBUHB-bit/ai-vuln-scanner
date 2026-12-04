"""Tests for the v2 scanner (stdlib unittest only)."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ai_vuln_scanner.filtering import (
    apply_ignore,
    filter_by_severity,
    load_ignore_rules,
    normalise_severity,
    parse_ignore_text,
)
from ai_vuln_scanner.llm import LocalTriage, NullTriage, OpenAITriage
from ai_vuln_scanner.report import build_report, render_sarif
from ai_vuln_scanner.scanner import (
    scan_file,
    scan_path,
    scan_path_with_counts,
    scan_source,
)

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


class TestSarif(unittest.TestCase):
    def _sarif_for(self, path):
        _, findings = scan_file(path)
        report = build_report([(str(path), findings)])
        return report, render_sarif(report)

    def test_sarif_structure(self):
        report, sarif = self._sarif_for(ROOT / "examples" / "vulnerable_example.py")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["$schema"], "https://json.schemastore.org/sarif-2.1.0.json")
        run = sarif["runs"][0]
        driver = run["tool"]["driver"]
        self.assertEqual(driver["name"], "ai-vuln-scanner")
        self.assertEqual(driver["version"], "0.3.0")
        self.assertEqual(driver["informationUri"], "https://github.com/VulnDreamer/ai-vuln-scanner")
        # One rule per known vulnerability type, stable IDs.
        self.assertEqual(len(driver["rules"]), 7)
        self.assertEqual(
            [r["id"] for r in driver["rules"]],
            [f"AI-VULN-00{i}" for i in range(1, 8)],
        )
        self.assertEqual(len(run["results"]), 10)
        self.assertEqual(report["summary"]["total_findings"], 10)

    def test_sarif_level_mapping_and_locations(self):
        _, sarif = self._sarif_for(ROOT / "examples" / "vulnerable_example.py")
        results = sarif["runs"][0]["results"]
        by_type = {}
        for r in results:
            by_type.setdefault(r["properties"]["vuln_type"], []).append(r)
        # High -> error, Medium (XSS) -> warning.
        self.assertEqual(by_type["SQL Injection"][0]["level"], "error")
        self.assertEqual(by_type["Cross-Site Scripting (XSS)"][0]["level"], "warning")
        self.assertEqual(by_type["SQL Injection"][0]["ruleId"], "AI-VULN-001")
        self.assertEqual(by_type["Hardcoded Secret"][0]["ruleId"], "AI-VULN-006")
        for r in results:
            loc = r["locations"][0]["physicalLocation"]
            self.assertTrue(loc["artifactLocation"]["uri"].endswith("vulnerable_example.py"))
            self.assertGreaterEqual(loc["region"]["startLine"], 1)
            self.assertGreaterEqual(loc["region"]["startColumn"], 1)
            self.assertIn("Fix:", r["message"]["text"])

    def test_sarif_with_no_findings(self):
        _, sarif = self._sarif_for(ROOT / "examples" / "clean_example.py")
        self.assertEqual(sarif["runs"][0]["results"], [])
        # Rules are still declared, so the document stays valid.
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 7)

    def test_sarif_is_json_serialisable(self):
        _, sarif = self._sarif_for(ROOT / "examples" / "vulnerable_example.py")
        self.assertEqual(json.loads(json.dumps(sarif))["version"], "2.1.0")


class TestFiltering(unittest.TestCase):
    def _vulnerable(self):
        return scan_file(ROOT / "examples" / "vulnerable_example.py")[1]

    def test_filter_by_severity(self):
        findings = self._vulnerable()
        self.assertEqual(len(filter_by_severity(findings, "High")), 9)
        self.assertEqual(len(filter_by_severity(findings, "Medium")), 10)
        self.assertEqual(len(filter_by_severity(findings, "Low")), 10)
        self.assertEqual(len(filter_by_severity(findings, None)), 10)

    def test_normalise_severity_rejects_unknown(self):
        with self.assertRaises(ValueError):
            normalise_severity("Critical")
        self.assertEqual(normalise_severity("high"), "High")

    def test_parse_ignore_text(self):
        rules = parse_ignore_text(
            "# a comment\n"
            "\n"
            "examples/vulnerable_example.py:66:Hardcoded Secret\n"
            "not-a-valid-line\n"
            "*:*:Hardcoded Secret\n"
        )
        self.assertEqual(len(rules), 2)
        self.assertEqual(rules[0].line, 66)
        self.assertIsNone(rules[1].line)

    def test_ignore_specific_finding(self):
        _, findings = scan_file(ROOT / "examples" / "vulnerable_example.py")
        results = [(str(ROOT / "examples" / "vulnerable_example.py"), findings)]
        rules = parse_ignore_text("examples/vulnerable_example.py:66:Hardcoded Secret\n")
        filtered, ignored = apply_ignore(results, rules)
        self.assertEqual(ignored, 1)
        self.assertEqual(sum(len(f) for _, f in filtered), 9)
        self.assertNotIn("Hardcoded Secret", {f.vuln_type for _, fs in filtered for f in fs})

    def test_ignore_wildcards(self):
        _, findings = scan_file(ROOT / "examples" / "vulnerable_example.py")
        path = str(ROOT / "examples" / "vulnerable_example.py")
        # Type wildcard drops only the secret.
        filtered, ignored = apply_ignore(
            [(path, findings)], parse_ignore_text("*:*:Hardcoded Secret\n"))
        self.assertEqual((ignored, sum(len(f) for _, f in filtered)), (1, 9))
        # File wildcard drops everything in that file.
        filtered, ignored = apply_ignore(
            [(path, findings)], parse_ignore_text("vulnerable_example.py:*:*\n"))
        self.assertEqual((ignored, sum(len(f) for _, f in filtered)), (10, 0))
        # Type glob: all *Injection findings (SQL + command, 3 total).
        filtered, ignored = apply_ignore(
            [(path, findings)], parse_ignore_text("*:*:*Injection\n"))
        self.assertEqual(ignored, 3)

    def test_scan_path_min_severity_and_counts(self):
        results = scan_path(ROOT / "examples" / "vulnerable_example.py", min_severity="High")
        self.assertEqual(sum(len(f) for _, f in results), 9)
        results, ignored = scan_path_with_counts(
            ROOT / "examples" / "vulnerable_example.py",
            ignore_rules=parse_ignore_text("*:*:Hardcoded Secret\n"),
        )
        self.assertEqual(ignored, 1)
        self.assertEqual(sum(len(f) for _, f in results), 9)

    def test_load_ignore_rules_missing_file(self):
        self.assertEqual(load_ignore_rules(ROOT / "does-not-exist.ignore"), [])


class TestCliSarifAndFilters(unittest.TestCase):
    def _run_cli(self, *argv, cwd=None):
        return subprocess.run(
            [sys.executable, "scanner.py", *argv],
            cwd=cwd or ROOT, capture_output=True, text=True, timeout=60,
        )

    def test_cli_format_sarif(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "results.sarif"
            proc = self._run_cli(
                "examples/", "--format", "sarif", "--output", str(out))
            # Exit 1: the vulnerable example has findings by design.
            self.assertEqual(proc.returncode, 1)
            sarif = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"][0]["results"]), 10)

    def test_cli_sarif_flag_and_min_severity(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "results.sarif"
            proc = self._run_cli("examples/", "--sarif", "--output", str(out))
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(
                len(json.loads(out.read_text(encoding="utf-8"))["runs"][0]["results"]), 10)
        proc = self._run_cli(
            "examples/vulnerable_example.py", "--min-severity", "High")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("Findings: 9", proc.stdout)
        proc = self._run_cli("examples/clean_example.py", "--min-severity", "High")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("No issues found.", proc.stdout)

    def test_cli_ignore_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            ignore = Path(tmp) / "ignore.txt"
            ignore.write_text("*:*:Hardcoded Secret\n", encoding="utf-8")
            proc = self._run_cli(
                "examples/vulnerable_example.py", "--ignore-file", str(ignore))
            self.assertEqual(proc.returncode, 1)
            self.assertIn("Findings: 9", proc.stdout)
            self.assertIn("Ignored findings: 1", proc.stdout)

    def test_cli_bad_severity(self):
        proc = self._run_cli("examples/", "--min-severity", "Critical")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("unknown severity", proc.stderr)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""AI Vuln Scanner — v1 CLI.

Usage:
    python scanner.py <path> [--json] [--output FILE]
    python scanner.py examples/vulnerable_example.py
    python scanner.py examples/ --json

<path> can be a single .py file or a directory (scanned recursively).
No API key is needed: v1 uses heuristic/static rules only.
See src/ai_vuln_scanner/llm.py for the future LLM triage extension point.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Allow running from the repo root without installing the package.
sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from ai_vuln_scanner.report import build_report, render_json, render_text
from ai_vuln_scanner.scanner import scan_path


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="AI code vulnerability scanner (v1, heuristic rules)"
    )
    parser.add_argument("path", help="Python file or directory to scan")
    parser.add_argument("--json", action="store_true", help="Output JSON instead of text")
    parser.add_argument("--format", choices=["text", "json"], default=None,
                        help="Output format (overrides --json)")
    parser.add_argument("--output", help="Write the report to FILE instead of stdout")
    args = parser.parse_args(argv)

    try:
        results = scan_path(args.path)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    report = build_report(results)
    fmt = args.format or ("json" if args.json else "text")
    text = render_json(report) if fmt == "json" else render_text(report)

    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    else:
        print(text, end="" if text.endswith("\n") else "\n")

    # Exit 1 when findings exist, so CI can fail the build.
    return 1 if report["summary"]["total_findings"] else 0


if __name__ == "__main__":
    raise SystemExit(main())

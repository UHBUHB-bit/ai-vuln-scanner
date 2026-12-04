#!/usr/bin/env python3
"""AI Vuln Scanner — v2 CLI.

Usage:
    python scanner.py <path> [--json] [--output FILE]
    python scanner.py examples/vulnerable_example.py
    python scanner.py examples/ --json
    python scanner.py examples/ --llm

<path> can be a single .py file or a directory (scanned recursively).
No API key is needed by default: v2 uses heuristic/static rules plus
a local, no-network triage (see src/ai_vuln_scanner/llm.py).

LLM triage is opt-in: --llm or AI_VULN_SCANNER_LLM=1 enables the
OpenAI-compatible triage, which reads its key only from the
environment (AI_VULN_SCANNER_LLM_API_KEY or OPENAI_API_KEY) and
falls back to local triage when no key is set. --no-llm disables
all triage and shows raw heuristic findings.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Allow running from the repo root without installing the package.
sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from ai_vuln_scanner import __version__
from ai_vuln_scanner.llm import resolve_triage
from ai_vuln_scanner.report import build_report, render_json, render_text
from ai_vuln_scanner.scanner import scan_path


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="AI code vulnerability scanner (v2, heuristic rules + local/LLM triage)"
    )
    parser.add_argument("path", help="Python file or directory to scan")
    parser.add_argument("--json", action="store_true", help="Output JSON instead of text")
    parser.add_argument("--format", choices=["text", "json"], default=None,
                        help="Output format (overrides --json)")
    parser.add_argument("--output", help="Write the report to FILE instead of stdout")
    parser.add_argument("--llm", action="store_true",
                        help="Enable OpenAI-compatible LLM triage (needs API key in env; falls back to local triage without one)")
    parser.add_argument("--no-llm", action="store_true",
                        help="Disable all triage, show raw heuristic findings")
    args = parser.parse_args(argv)

    triage = resolve_triage(use_llm=args.llm, no_llm=args.no_llm)

    try:
        results = scan_path(args.path, triage=triage)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    report = build_report(results, version=__version__)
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

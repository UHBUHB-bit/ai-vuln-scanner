"""Scanner engine: parse Python files and run the v2 rules + triage."""

from __future__ import annotations

import ast
from pathlib import Path

from .llm import LocalTriage
from .rules import run_all_rules


def _apply_triage(findings, triage, source):
    """Run triage over findings. ``None`` from triage drops a finding."""
    if triage is None:
        triage = LocalTriage()
    kept = []
    for finding in findings:
        try:
            result = triage.triage(finding, source)
        except Exception:
            result = finding
        if result is not None:
            kept.append(result)
    return kept


def scan_source(source, filename="<string>", triage=None):
    """Scan one Python source string. Returns a list of Finding objects.

    ``triage`` defaults to LocalTriage (no network, no key). Pass
    NullTriage for raw heuristic findings, or OpenAITriage for
    LLM-assisted triage (falls back to local when no key is set).
    """
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError:
        # v2 does not try to scan files it cannot parse.
        return []
    # rules._source_segment needs the original source.
    tree._source = source
    findings = run_all_rules(tree)
    return _apply_triage(findings, triage, source)


def scan_file(path, triage=None):
    """Scan one file. Returns (path, findings)."""
    path = Path(path)
    source = path.read_text(encoding="utf-8")
    return str(path), scan_source(source, filename=str(path), triage=triage)


def scan_path(target, triage=None):
    """Scan a file or a directory (recursively, *.py only).

    Returns a list of (path, findings) tuples.
    """
    target = Path(target)
    if target.is_file():
        files = [target]
    elif target.is_dir():
        files = sorted(target.rglob("*.py"))
    else:
        raise FileNotFoundError(f"not found: {target}")

    results = []
    for f in files:
        # Skip virtual environments and caches by name.
        if ".venv" in f.parts or "venv" in f.parts or "__pycache__" in f.parts:
            continue
        try:
            results.append(scan_file(f, triage=triage))
        except UnicodeDecodeError:
            continue
    return results

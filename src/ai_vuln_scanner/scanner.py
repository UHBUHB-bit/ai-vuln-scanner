"""Scanner engine: parse Python files and run the v1 rules."""

from __future__ import annotations

import ast
from pathlib import Path

from .rules import run_all_rules


def scan_source(source, filename="<string>"):
    """Scan one Python source string. Returns a list of Finding objects."""
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError as exc:
        # v1 does not try to scan files it cannot parse.
        return []
    # rules._source_segment needs the original source.
    tree._source = source
    return run_all_rules(tree)


def scan_file(path):
    """Scan one file. Returns (path, findings)."""
    path = Path(path)
    source = path.read_text(encoding="utf-8")
    return str(path), scan_source(source, filename=str(path))


def scan_path(target):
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
            results.append(scan_file(f))
        except UnicodeDecodeError:
            continue
    return results

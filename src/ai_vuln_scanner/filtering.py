"""Severity filtering and ignore-file support (v3).

Ignore-file format — one rule per line, ``#`` comments and blank
lines are ignored:

    # file:line:type — any field may be "*" (wildcard)
    examples/vulnerable_example.py:66:Hardcoded Secret
    *:*:Hardcoded Secret
    legacy.py:*:*

A rule drops a finding when the file, line and type all match.
The file field matches the scanned path, its basename, or a
path suffix, so ``vulnerable_example.py`` also matches
``examples/vulnerable_example.py``. The type field supports
``fnmatch`` wildcards, e.g. ``*Injection``.
"""

from __future__ import annotations

import fnmatch
from pathlib import Path

SEVERITY_RANK = {"Low": 1, "Medium": 2, "High": 3}

DEFAULT_IGNORE_FILENAME = ".ai-vuln-scanner-ignore"


def normalise_severity(value):
    """Normalise a severity name, or raise ValueError for unknown ones."""
    if value is None:
        return None
    name = str(value).strip().capitalize()
    if name not in SEVERITY_RANK:
        raise ValueError(
            f"unknown severity {value!r}; expected one of High, Medium, Low"
        )
    return name


def filter_by_severity(findings, min_severity):
    """Keep findings at or above ``min_severity`` (None keeps all)."""
    minimum = normalise_severity(min_severity)
    if minimum is None:
        return list(findings)
    rank = SEVERITY_RANK[minimum]
    return [f for f in findings if SEVERITY_RANK.get(f.severity, 0) >= rank]


class IgnoreRule:
    """One ``file:line:type`` ignore rule (``*`` = wildcard)."""

    def __init__(self, file_pattern, line, type_pattern):
        self.file_pattern = file_pattern
        self.line = line  # int, or None for "*"
        self.type_pattern = type_pattern

    def __repr__(self):
        line = "*" if self.line is None else str(self.line)
        return f"IgnoreRule({self.file_pattern}:{line}:{self.type_pattern})"

    def matches(self, file, line, vuln_type):
        if self.line is not None and self.line != line:
            return False
        if not _type_matches(self.type_pattern, vuln_type):
            return False
        return _file_matches(self.file_pattern, file)


def _type_matches(pattern, vuln_type):
    if pattern == "*":
        return True
    return fnmatch.fnmatchcase(vuln_type, pattern)


def _file_matches(pattern, file):
    if pattern == "*":
        return True
    if fnmatch.fnmatch(file, pattern):
        return True
    name = Path(file).name
    if fnmatch.fnmatch(name, pattern):
        return True
    # Suffix match: "vulnerable_example.py" matches
    # "examples/vulnerable_example.py", and a relative pattern
    # matches a path scanned from a different working directory.
    if file.endswith(pattern) or file.endswith("/" + pattern):
        return True
    return False


def parse_ignore_line(line):
    """Parse one ignore-file line; return an IgnoreRule or None.

    Returns None for blank lines, comments, and malformed lines
    (malformed lines are skipped, never fatal).
    """
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    parts = stripped.split(":", 2)
    if len(parts) != 3:
        return None
    file_pattern, line_part, type_pattern = (p.strip() for p in parts)
    if not file_pattern or not type_pattern:
        return None
    if line_part == "*":
        line_no = None
    else:
        try:
            line_no = int(line_part)
        except ValueError:
            return None
    return IgnoreRule(file_pattern, line_no, type_pattern)


def parse_ignore_text(text):
    """Parse a whole ignore file's text into a list of IgnoreRules."""
    rules = []
    for line in text.splitlines():
        rule = parse_ignore_line(line)
        if rule is not None:
            rules.append(rule)
    return rules


def load_ignore_rules(path):
    """Load ignore rules from ``path``; missing file -> no rules."""
    path = Path(path)
    if not path.is_file():
        return []
    return parse_ignore_text(path.read_text(encoding="utf-8"))


def find_default_ignore_files(target):
    """Candidate ``.ai-vuln-scanner-ignore`` locations for a scan.

    Checked in order: the current working directory, then the
    directory containing the scan target (or the target itself if
    it is a directory). Duplicates are removed.
    """
    candidates = [Path.cwd() / DEFAULT_IGNORE_FILENAME]
    target = Path(target)
    base = target if target.is_dir() else target.parent
    candidate = base / DEFAULT_IGNORE_FILENAME
    if candidate not in candidates:
        candidates.append(candidate)
    return [c for c in candidates if c.is_file()]


def load_default_ignore_rules(target):
    """Load rules from every default ignore file found for ``target``."""
    rules = []
    for path in find_default_ignore_files(target):
        rules.extend(load_ignore_rules(path))
    return rules


def apply_ignore(results, rules):
    """Drop ignored findings from ``results``.

    Returns ``(filtered_results, ignored_count)``. ``results`` is a
    list of (path, findings) tuples; empty files are kept so the
    ``files_scanned`` count does not change.
    """
    if not rules:
        return results, 0
    ignored = 0
    filtered = []
    for path, findings in results:
        kept = []
        for f in findings:
            if any(r.matches(path, f.line, f.vuln_type) for r in rules):
                ignored += 1
            else:
                kept.append(f)
        filtered.append((path, kept))
    return filtered, ignored


def apply_filters(results, min_severity=None, ignore_rules=None):
    """Apply ignore rules, then the severity floor.

    Returns ``(filtered_results, ignored_count)``. Severity filtering
    happens after ignoring, so a finding dropped by an ignore rule
    is counted as ignored, not as filtered out by severity.
    """
    filtered, ignored = apply_ignore(results, ignore_rules or [])
    if min_severity is not None:
        filtered = [
            (path, filter_by_severity(findings, min_severity))
            for path, findings in filtered
        ]
    return filtered, ignored

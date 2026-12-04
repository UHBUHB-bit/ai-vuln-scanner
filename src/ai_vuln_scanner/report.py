"""Report rendering: human-readable text and JSON."""

from __future__ import annotations

import json


def build_report(results, tool_name="ai-vuln-scanner", version="0.2.0"):
    """Build a report dict from scan results.

    ``results`` is a list of (path, findings) tuples.
    """
    findings = []
    for path, file_findings in results:
        for f in file_findings:
            d = f.to_dict()
            d["file"] = path
            findings.append(d)

    summary = {
        "files_scanned": len(results),
        "total_findings": len(findings),
        "by_severity": {
            "High": sum(1 for f in findings if f["severity"] == "High"),
            "Medium": sum(1 for f in findings if f["severity"] == "Medium"),
            "Low": sum(1 for f in findings if f["severity"] == "Low"),
        },
        "by_type": {},
    }
    for f in findings:
        summary["by_type"][f["type"]] = summary["by_type"].get(f["type"], 0) + 1

    return {
        "tool": tool_name,
        "version": version,
        "summary": summary,
        "findings": findings,
    }


def render_text(report):
    lines = []
    lines.append("AI Vuln Scanner — report")
    s = report["summary"]
    lines.append(
        f"Files scanned: {s['files_scanned']}  |  "
        f"Findings: {s['total_findings']}  "
        f"(High: {s['by_severity']['High']}, "
        f"Medium: {s['by_severity']['Medium']}, "
        f"Low: {s['by_severity']['Low']})"
    )
    lines.append("")
    if not report["findings"]:
        lines.append("No issues found.")
        return "\n".join(lines)

    for i, f in enumerate(report["findings"], start=1):
        lines.append(f"[{i}] {f['severity']} — {f['type']} — {f['file']}:{f['line']}")
        lines.append(f"    {f['title']}")
        lines.append(f"    Why: {f['explanation']}")
        lines.append(f"    Fix: {f['fix']}")
        if f.get("triage_note"):
            lines.append(f"    Triage: {f['triage_note']}")
        if f.get("code"):
            lines.append(f"    Code: {f['code'].strip()}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render_json(report):
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"

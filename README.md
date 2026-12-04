# AI Vuln Scanner

A small Python CLI code vulnerability scanner. Give it a Python file or
directory and it reports likely vulnerabilities with a line number,
severity, explanation, and a suggested fix.

v1 is heuristic / static-rule based: fast, explainable, and it needs
**no API key**. The code is structured so LLM triage can be plugged in
later (see `src/ai_vuln_scanner/llm.py`).

## What v1 detects

| Type | Severity | Example |
| --- | --- | --- |
| SQL Injection (CWE-89) | High | `cursor.execute(f"SELECT ... '{username}'")` |
| Cross-Site Scripting, XSS (CWE-79) | Medium | `return f"<h1>{name}</h1>"` without escaping |
| Command Injection (CWE-78) | High | `os.system(f"ping {host}")` |

Notes:

- Function parameters are treated as user-controlled input in v1.
  That is intentionally conservative for a learning scanner; a future
  LLM triage step can reduce false positives.
- Parameterised queries (`execute("... %s ...", (value,))`),
  `html.escape()` output, and `subprocess.run([...], shell=False)`
  are treated as safe.

## Install

Python 3.10+ only, no third-party dependencies.

```bash
git clone https://github.com/VulnDreamer/ai-vuln-scanner.git
cd ai-vuln-scanner
# no pip install needed for v1
```

## Run

```bash
# Scan one file (text report)
python scanner.py examples/vulnerable_example.py

# Scan a directory, JSON output
python scanner.py examples/ --json

# Write the report to a file
python scanner.py examples/ --json --output report.json
```

Exit code is `1` when findings exist, `0` when clean — so CI can
fail the build on new findings.

## Example output

```
AI Vuln Scanner — report
Files scanned: 1  |  Findings: 4  (High: 3, Medium: 1, Low: 0)

[1] High — SQL Injection — examples/vulnerable_example.py:15
    SQL Injection (CWE-89)
    Why: A SQL query is built from user-controlled input instead of
    using a parameterised query. ...
    Fix: Use a parameterised query, e.g. cursor.execute(
    "SELECT * FROM users WHERE name = %s", (username,)) ...
```

JSON output has the same fields under `findings[]`:
`file`, `line`, `column`, `type`, `severity`, `title`,
`explanation`, `fix`, `code`, plus a `summary`.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Project layout

```
scanner.py                    # CLI entry point
src/ai_vuln_scanner/
  scanner.py                  # parse + scan files / directories
  rules.py                    # v1 detectors (SQLi, XSS, command injection)
  report.py                   # text + JSON report rendering
  llm.py                      # pluggable LLM triage (stub in v1)
examples/
  vulnerable_example.py       # deliberately vulnerable, flags all 3 types
  clean_example.py            # safe patterns, should report nothing
tests/
  test_scanner.py             # unittest, stdlib only
```

## Roadmap

- LLM triage in `llm.py` to confirm / explain findings and cut false positives
- More languages and more rules (SSRF, path traversal, hard-coded secrets)
- SARIF output for GitHub code scanning

## Contributors

- KeyStone / Kidani (VulnDreamer) — project owner, direction and security review
- Muse — AI assistant, built v1 scanner, rules, reports and tests

## License

MIT — see `LICENSE`. Only scan code you own or are authorised to test.

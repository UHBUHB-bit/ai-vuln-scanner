# AI Vuln Scanner

A small Python CLI code vulnerability scanner. Give it a Python file or
directory and it reports likely vulnerabilities with a line number,
severity, explanation, and a suggested fix.

v2 is heuristic / static-rule based: fast, explainable, and it needs
**no API key** by default. A local, no-network triage step cuts false
positives, and an optional OpenAI-compatible LLM triage can be enabled
(see "LLM triage" below).

## What v2 detects

| Type | Severity | Example |
| --- | --- | --- |
| SQL Injection (CWE-89) | High | `cursor.execute(f"SELECT ... '{username}'")` |
| Cross-Site Scripting, XSS (CWE-79) | Medium | `return f"<h1>{name}</h1>"` without escaping |
| Command Injection (CWE-78) | High | `os.system(f"ping {host}")` |
| Path Traversal (CWE-22) | High | `open(user_path)` / `open(os.path.join("data", name))` |
| Server-Side Request Forgery, SSRF (CWE-918) | High | `requests.get(url)` with a user-controlled URL |
| Hardcoded Secret (CWE-798) | Medium/High | `API_KEY = "sk-live-..."` |
| Insecure Deserialization (CWE-502) | High | `pickle.loads(data)` / `yaml.load(data)` |

Notes:

- Function parameters are treated as user-controlled input.
  That is intentionally conservative for a learning scanner; the
  triage step below reduces false positives.
- Safe patterns are not flagged: parameterised queries
  (`execute("... %s ...", (value,))`), `html.escape()` output,
  `subprocess.run([...], shell=False)`, `os.path.basename()`,
  constant URLs, secrets from `os.environ`, `json.loads()`, and
  `yaml.safe_load()`.

## LLM triage

Default (no flag, no key needed): **local triage**. It re-reads the
source around a finding and drops it only when it can see an explicit
guard in the same function — e.g. `if ".." in filename: raise` for
Path Traversal, or an allow-list `startswith("https://...")` check for
SSRF. It also downgrades SSRF to Medium when only the URL path (not
the host) is user-controlled. Anything it cannot prove safe is kept,
and a changed finding carries a `triage_note` in the JSON report.

Optional LLM triage, stdlib only, no new dependencies:

```bash
export AI_VULN_SCANNER_LLM_API_KEY="..."   # or OPENAI_API_KEY
export AI_VULN_SCANNER_LLM_MODEL="gpt-4o-mini"          # optional
export AI_VULN_SCANNER_LLM_BASE_URL="https://api.openai.com/v1"  # optional
python scanner.py examples/ --llm
# or: AI_VULN_SCANNER_LLM=1 python scanner.py examples/
```

With `--llm` and no key set, the scanner falls back silently to
local triage and never fails the scan. `--no-llm` disables all
triage and shows raw heuristic findings (12 findings on `examples/`,
vs 10 with the default local triage, because the two guarded safe
cases in `clean_example.py` are then flagged).

Keys are read only from environment variables. Never commit a key;
there is no `.env` support and no key is written to any report.

## Install

Python 3.10+ only, no third-party dependencies.

```bash
git clone https://github.com/VulnDreamer/ai-vuln-scanner.git
cd ai-vuln-scanner
# no pip install needed
```

## Run

```bash
# Scan one file (text report)
python scanner.py examples/vulnerable_example.py

# Scan a directory, JSON output
python scanner.py examples/ --json

# Write the report to a file
python scanner.py examples/ --json --output report.json

# Enable LLM triage (optional, needs an API key in env)
python scanner.py examples/ --llm
```

Exit code is `1` when findings exist, `0` when clean — so CI can
fail the build on new findings.

## Example output

```
AI Vuln Scanner — report
Files scanned: 1  |  Findings: 10  (High: 9, Medium: 1, Low: 0)

[1] High — SQL Injection — examples/vulnerable_example.py:27
    SQL Injection (CWE-89)
    Why: A SQL query is built from user-controlled input instead of
    using a parameterised query. ...
    Fix: Use a parameterised query, e.g. cursor.execute(
    "SELECT * FROM users WHERE name = %s", (username,)) ...
```

JSON output has the same fields under `findings[]`:
`file`, `line`, `column`, `type`, `severity`, `title`,
`explanation`, `fix`, `code`, plus a `summary` and a `triage_note`
when triage changed a finding.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Project layout

```
scanner.py                    # CLI entry point
src/ai_vuln_scanner/
  scanner.py                  # parse + scan files / directories, apply triage
  rules.py                    # v2 detectors (7 types)
  report.py                   # text + JSON report rendering
  llm.py                      # LocalTriage (default), NullTriage, OpenAITriage
examples/
  vulnerable_example.py       # deliberately vulnerable, flags all 7 types (10 findings)
  clean_example.py            # safe patterns, should report nothing
tests/
  test_scanner.py             # unittest, stdlib only (12 tests)
```

## Version

- **v2 (0.2.0)** — LLM triage (local default, optional OpenAI-compatible),
  plus Path Traversal, SSRF, Hardcoded Secret and Insecure
  Deserialization rules. 10 findings on the vulnerable example
  (was 4 in v1), 0 on the clean example.
- **v1 (0.1.0)** — SQL Injection, XSS, Command Injection only.

## Roadmap

- SARIF output for GitHub code scanning
- More languages and more rules (e.g. more SSRF / secret patterns)
- Better taint tracking (inter-procedural, data-flow)

## Contributors

- KeyStone / Kidani (VulnDreamer) — project owner, direction and security review
- Muse — AI assistant, built v1 scanner, rules, reports and tests

## License

MIT — see `LICENSE`. Only scan code you own or are authorised to test.

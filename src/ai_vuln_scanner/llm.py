"""Pluggable LLM triage (stub for v1).

v1 does NOT call any LLM and does NOT need an API key.
The heuristic rules in rules.py are the whole v1 engine.

This module is the extension point for a future version:

    class LLMTriage:
        def triage(self, finding, source): ...
            # Return True to keep the finding, False to drop it,
            # or an updated severity / explanation.

To enable it later, implement a triage class with that interface,
pass it to the scanner, and keep secrets (API keys) in environment
variables only -- never commit them. See README.md.
"""


class NullTriage:
    """Default triage: keep every heuristic finding unchanged."""

    def triage(self, finding, source):
        return finding

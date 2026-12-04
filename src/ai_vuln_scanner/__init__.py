"""AI code vulnerability scanner — v1."""

__version__ = "0.1.0"

from .scanner import scan_file, scan_path, scan_source  # noqa: F401
from .rules import Finding  # noqa: F401

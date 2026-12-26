"""prompt-injection-firewall: offline heuristic detector for
prompt-injection patterns in user, tool, and document text.

Defensive tool for authorised use.  It is a pattern-matching layer, not a
guarantee: see the README limitations section.
"""

__version__ = "0.1.0"

from .models import Finding, ScanResult
from .redaction import quarantine_text, redact_text
from .scanner import scan_text

__all__ = [
    "__version__",
    "Finding",
    "ScanResult",
    "scan_text",
    "redact_text",
    "quarantine_text",
]

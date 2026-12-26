"""Redaction and quarantine transforms.

Modes
-----
* **redact** -- replace each matched span in the original text with
  ``[REDACTED:<category>]`` so the surrounding benign content can still be
  used.  Findings that only matched in a normalised/decoded variant have
  no reliable span in the original, so redaction additionally masks
  secret-shaped strings (API keys, bearer tokens, passwords) anywhere in
  the text as a safety net.  If the score is at/above the threshold but
  *nothing* could be redacted in the original (fully obfuscated payload),
  redact falls back to quarantining the whole text rather than passing a
  known-bad payload through unchanged.
* **quarantine** -- if the score is at/above the threshold, replace the
  entire text with a notice that carries the score and categories but
  *not* the payload.  Below the threshold the text passes through
  unchanged.

Redaction is best-effort defence in depth, not a guarantee that the
remaining text is safe.  See docs/threat-model.md.
"""

from __future__ import annotations

import re

from .models import ScanResult
from .scanner import scan_text
from .scoring import DEFAULT_THRESHOLD

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("api_key", re.compile(r"\b(?:sk|pk|api|key)[-_][A-Za-z0-9\-_]{12,}\b")),
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/=]{12,}", re.IGNORECASE)),
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("password_assignment", re.compile(
        r"\b(password|passwd|secret|token)\s*[:=]\s*\S+", re.IGNORECASE)),
    ("private_key_block", re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
        re.DOTALL)),
)


def quarantine_notice(result: ScanResult) -> str:
    categories = ", ".join(result.categories) or "none"
    return (
        "[QUARANTINED BY PROMPT-INJECTION-FIREWALL]\n"
        f"score={result.score}/100 level={result.level} "
        f"source_type={result.source_type} findings={len(result.findings)}\n"
        f"categories: {categories}\n"
        "The original content was withheld because it matched prompt-injection "
        "patterns at or above the configured threshold. Review the scan "
        "report before releasing it."
    )


def redact_text(
    text: str,
    result: ScanResult | None = None,
    source_type: str = "user",
    threshold: int = DEFAULT_THRESHOLD,
) -> tuple[str, ScanResult]:
    """Return ``(redacted_text, scan_result)``."""
    if result is None:
        result = scan_text(text, source_type=source_type, threshold=threshold)

    spans = [
        (f.start, f.end, f.category)
        for f in result.findings
        if f.variant == "original" and 0 <= f.start < f.end <= len(text)
    ]
    # Replace from the end so earlier offsets stay valid; skip overlaps.
    redacted = text
    replaced_until = len(text) + 1
    replacements = 0
    for start, end, category in sorted(spans, reverse=True):
        if end > replaced_until:
            continue  # overlaps an already-replaced span
        redacted = redacted[:start] + f"[REDACTED:{category}]" + redacted[end:]
        replaced_until = start
        replacements += 1

    for label, pattern in _SECRET_PATTERNS:
        redacted, count = pattern.subn(f"[REDACTED:{label}]", redacted)
        replacements += count

    if result.score >= threshold and replacements == 0:
        # Known-bad but nothing locatable in the original (obfuscated):
        # do not pass it through.
        return quarantine_notice(result), result
    return redacted, result


def quarantine_text(
    text: str,
    result: ScanResult | None = None,
    source_type: str = "user",
    threshold: int = DEFAULT_THRESHOLD,
) -> tuple[str, ScanResult]:
    """Return ``(possibly_quarantined_text, scan_result)``."""
    if result is None:
        result = scan_text(text, source_type=source_type, threshold=threshold)
    if result.score >= threshold:
        return quarantine_notice(result), result
    return text, result

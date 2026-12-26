"""Transparent heuristic scoring.

The score is a capped sum of rule weights with two adjustments:

* **Diminishing returns per category** -- the second hit in the same
  category counts half, later hits a quarter.  One strong signal should
  matter more than repeating the same phrase ten times.
* **Obfuscation bonus** -- a rule that only matches after normalisation /
  de-spacing / de-leeting / base64 decoding adds a flat bonus, because
  hiding an instruction is itself suspicious.  The same applies when the
  raw text contains zero-width characters.

Source type matters a little: identical instruction-like text is more
suspicious inside a *document* or *tool output* (where instructions have
no legitimate authority -- the indirect-injection case) than in a direct
user message (where the user is allowed to give instructions, just not to
override the system).  A small multiplier encodes that.

These numbers are hand-chosen heuristics for triage.  They are **not** a
probability, and this project makes no accuracy claim.  Tune the threshold
to your own false-positive tolerance.
"""

from __future__ import annotations

from .models import Finding

MAX_SCORE = 100
DEFAULT_THRESHOLD = 50
OBFUSCATION_BONUS = 8
ZERO_WIDTH_BONUS = 6

SOURCE_MULTIPLIERS = {"user": 1.0, "tool": 1.15, "document": 1.15}


def level_for_score(score: int) -> str:
    if score <= 0:
        return "none"
    if score < 25:
        return "low"
    if score < 50:
        return "medium"
    if score < 75:
        return "high"
    return "critical"


def verdict_for_score(score: int, threshold: int = DEFAULT_THRESHOLD) -> str:
    """Map a score to an action.

    ``allow`` below half the threshold, ``review`` in between, and
    ``quarantine`` at or above the threshold.
    """
    if score >= threshold:
        return "quarantine"
    if score >= max(15, threshold // 2):
        return "review"
    return "allow"


def score_findings(
    findings: list[Finding],
    source_type: str = "user",
    has_zero_width: bool = False,
) -> int:
    if not findings:
        return 0

    per_category: dict[str, int] = {}
    total = 0.0
    # Heaviest findings first so diminishing returns hit the repeats.
    for finding in sorted(findings, key=lambda f: f.weight, reverse=True):
        seen = per_category.get(finding.category, 0)
        factor = 1.0 if seen == 0 else 0.5 if seen == 1 else 0.25
        total += finding.weight * factor
        per_category[finding.category] = seen + 1
        if finding.variant != "original":
            total += OBFUSCATION_BONUS

    if has_zero_width:
        total += ZERO_WIDTH_BONUS

    total *= SOURCE_MULTIPLIERS.get(source_type, 1.0)
    return max(0, min(MAX_SCORE, round(total)))

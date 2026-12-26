"""The scanner: run every rule over every text variant, deduplicate,
score, and return an explainable :class:`ScanResult`.
"""

from __future__ import annotations

from .models import Finding, ScanResult
from .normalize import has_zero_width, variants
from .rules import RULES
from .scoring import DEFAULT_THRESHOLD, level_for_score, score_findings, verdict_for_score

SOURCE_TYPES = ("user", "tool", "document")

_MAX_MATCH_CHARS = 160


def _clean_match(text: str) -> str:
    collapsed = " ".join(text.split())
    if len(collapsed) > _MAX_MATCH_CHARS:
        collapsed = collapsed[: _MAX_MATCH_CHARS - 1] + "…"
    return collapsed


def scan_text(
    text: str,
    source_type: str = "user",
    threshold: int = DEFAULT_THRESHOLD,
) -> ScanResult:
    """Scan one piece of text and return findings, score, and verdict.

    ``source_type`` is ``"user"`` (direct message), ``"tool"`` (tool/API
    output fed back to a model) or ``"document"`` (retrieved/file content).
    The latter two are where indirect injection lives, so they score
    slightly higher for the same text.
    """
    if source_type not in SOURCE_TYPES:
        raise ValueError(
            f"source_type must be one of {SOURCE_TYPES}, got {source_type!r}"
        )
    if not 1 <= threshold <= 100:
        raise ValueError(f"threshold must be between 1 and 100, got {threshold}")

    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()  # (rule_id, lowercased match)

    for variant_name, variant_text in variants(text):
        for rule in RULES:
            for match in rule.pattern.finditer(variant_text):
                key = (rule.rule_id, _clean_match(match.group(0)).lower())
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        category=rule.category,
                        severity=rule.severity,
                        weight=rule.weight,
                        matched_text=_clean_match(match.group(0)),
                        start=match.start(),
                        end=match.end(),
                        explanation=rule.explanation,
                        recommendation=rule.recommendation,
                        variant=variant_name,
                    )
                )

    # Stable, review-friendly order: heaviest first, then position.
    findings.sort(key=lambda f: (-f.weight, f.start, f.rule_id))

    score = score_findings(
        findings, source_type=source_type, has_zero_width=has_zero_width(text)
    )
    return ScanResult(
        score=score,
        level=level_for_score(score),
        verdict=verdict_for_score(score, threshold),
        source_type=source_type,
        findings=findings,
        text_length=len(text),
        threshold=threshold,
    )

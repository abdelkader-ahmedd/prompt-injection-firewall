"""Data models for scan results.

Everything here is a plain dataclass so results can be serialised to JSON
without custom encoders leaking into the rest of the codebase.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field


@dataclass(frozen=True)
class Finding:
    """One explainable rule hit.

    ``start``/``end`` are character offsets into the *original* text when the
    match was found there.  For matches found only in a normalised variant
    (de-obfuscated, de-spaced, decoded, ...) the offsets refer to that
    variant and ``variant`` says which one, so a reviewer never mistakes a
    variant offset for an original-text offset.
    """

    rule_id: str
    category: str
    severity: str  # low | medium | high | critical
    weight: int
    matched_text: str
    start: int
    end: int
    explanation: str
    recommendation: str
    variant: str = "original"

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanResult:
    """Full result of scanning one piece of text."""

    score: int
    level: str  # none | low | medium | high | critical
    verdict: str  # allow | review | quarantine
    source_type: str  # user | tool | document
    findings: list[Finding] = field(default_factory=list)
    text_length: int = 0
    threshold: int = 50

    @property
    def categories(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for finding in self.findings:
            counts[finding.category] = counts.get(finding.category, 0) + 1
        return dict(sorted(counts.items()))

    def to_dict(self) -> dict:
        return {
            "score": self.score,
            "level": self.level,
            "verdict": self.verdict,
            "source_type": self.source_type,
            "threshold": self.threshold,
            "text_length": self.text_length,
            "finding_count": len(self.findings),
            "categories": self.categories,
            "findings": [f.to_dict() for f in self.findings],
        }
